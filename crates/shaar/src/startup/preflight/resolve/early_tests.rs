//! The early finish, the given-up names and the warm start: scripted resolvers
//! on the paused clock; the warm cases read a temporary cache directory.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::time::Instant;

use crate::config::{BootstrapStartNote, NetworkSettings, ServerConfig, ServerOverrides};
use crate::native_discovery::runtime::publisher::warm_cache::policy::AddressPolicy;
use crate::native_discovery::runtime::publisher::warm_cache::{self, Stored};
use crate::startup::preflight::secure::BootstrapDnsFailure;
use crate::startup::{BootstrapSystemFailure, StartupError};

use super::early::{NUMERIC_GRACE, RESOLVE_GRACE};
use super::warm::warm_start;
use super::{
    RESOLVE_DEADLINE, SYSTEM_RESOLVE_DEADLINE, emit_downgrade_lines, resolve_auto_with,
    resolve_verified_with, resolve_with,
};

type VerifiedFuture<'a> = Pin<Box<dyn Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>> + 'a>>;
type SystemFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>>>>;

/// How one scripted name behaves: answers after a delay, or never.
#[derive(Clone, Copy)]
enum Script {
    Answer(u64, [u8; 4]),
    Refuse,
    Silent,
}

const ONE: [u8; 4] = [198, 51, 100, 7];
const TWO: [u8; 4] = [203, 0, 113, 9];

fn network(mode: &str, entries: &[&str]) -> NetworkSettings {
    let lines: String = entries
        .iter()
        .map(|entry| format!("            {entry}\n"))
        .collect();
    let text = format!(
        concat!(
            "target: 127.0.0.1:9000\nnetwork: {{\n    bootstrap_dns: {mode}\n",
            "    mainline: {{\n        bootstrap: [\n{lines}        ]\n    }}\n",
            "    signaling: {{\n        bind: 0.0.0.0:0\n    }}\n",
            "    ygg: {{\n        peers: [\n            tcp://127.0.0.1:9001\n",
            "        ]\n    }}\n}}\n"
        ),
        mode = mode,
        lines = lines
    );
    ServerConfig::from_text(&text, &ServerOverrides::default())
        .unwrap()
        .network()
        .unwrap()
        .clone()
}

fn two_names(mode: &str) -> NetworkSettings {
    network(mode, &["one.example:6881", "two.example:6881"])
}

fn v4(address: [u8; 4]) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::from(address), 6881)
}

/// Counts every lookup future that is gone, finished or dropped.
struct Gone(Arc<AtomicU32>);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

async fn play(script: Script) -> Option<Ipv4Addr> {
    match script {
        Script::Answer(millis, address) => {
            if millis > 0 {
                tokio::time::sleep(Duration::from_millis(millis)).await;
            }
            Some(Ipv4Addr::from(address))
        }
        Script::Refuse => None,
        Script::Silent => std::future::pending().await,
    }
}

/// Verified seam: `one.example` plays `one`, every other name plays `two`.
fn verified(
    one: Script,
    two: Script,
    gone: Arc<AtomicU32>,
) -> impl for<'a> Fn(&'a str) -> VerifiedFuture<'a> {
    move |name: &str| {
        let script = if name == "one.example" { one } else { two };
        let guard = Gone(Arc::clone(&gone));
        Box::pin(async move {
            let _guard = guard;
            play(script).await.ok_or(BootstrapDnsFailure::NoQuorum)
        })
    }
}

/// System seam with the same name split; counts the calls.
fn system<'c>(
    one: Script,
    two: Script,
    calls: &'c AtomicU32,
) -> impl Fn(String, u16) -> SystemFuture + 'c {
    move |name: String, port: u16| {
        calls.fetch_add(1, Ordering::SeqCst);
        let script = if name == "one.example" { one } else { two };
        Box::pin(async move {
            match play(script).await {
                Some(address) => Ok(vec![SocketAddr::from((address, port))]),
                None => Err(io::Error::other("no such host")),
            }
        })
    }
}

fn lines_of(resolved: &NetworkSettings) -> Vec<String> {
    use crate::network::observe::{SinkHandle, install_sink};
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured.lock().unwrap().push(line.to_owned())
    })));
    let _ = emit_downgrade_lines("client", resolved.clone());
    install_sink(None);
    std::mem::take(&mut *lines.lock().unwrap())
}

#[tokio::test(start_paused = true)]
async fn a_silent_name_is_given_up_after_the_grace_and_never_sent_to_the_system() {
    let gone = Arc::new(AtomicU32::new(0));
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let resolved = resolve_auto_with(
        &two_names("auto"),
        started + RESOLVE_DEADLINE,
        verified(Script::Answer(0, ONE), Script::Silent, Arc::clone(&gone)),
        system(Script::Refuse, Script::Answer(0, TWO), &calls),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(started.elapsed(), RESOLVE_GRACE);
    assert_eq!(resolved.mainline().unwrap().bootstrap(), [v4(ONE)]);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "slow is not failed");
    assert_eq!(gone.load(Ordering::SeqCst), 2, "no lookup stays behind");
    assert!(resolved.bootstrap_dns_downgrades().is_empty());
    assert_eq!(
        resolved.bootstrap_start_notes(),
        [BootstrapStartNote::EncryptedGivenUp]
    );
    assert_eq!(
        lines_of(&resolved),
        ["shaar: bootstrap-dns-given-up stage=encrypted role=client"]
    );
}

#[tokio::test(start_paused = true)]
async fn an_answer_inside_the_grace_is_used_and_a_later_one_is_not() {
    for (delay, expected, waited) in [
        (150, vec![v4(ONE), v4(TWO)], Duration::from_millis(150)),
        (1_000, vec![v4(ONE)], RESOLVE_GRACE),
    ] {
        let started = Instant::now();
        let resolved = resolve_verified_with(
            &two_names("verified"),
            started + RESOLVE_DEADLINE,
            verified(
                Script::Answer(0, ONE),
                Script::Answer(delay, TWO),
                Arc::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(started.elapsed(), waited, "delay {delay}");
        assert_eq!(resolved.mainline().unwrap().bootstrap(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn the_strict_mode_gives_up_a_silent_name_without_a_downgrade() {
    let started = Instant::now();
    let resolved = resolve_verified_with(
        &two_names("verified"),
        started + RESOLVE_DEADLINE,
        verified(Script::Silent, Script::Answer(300, TWO), Arc::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(300) + RESOLVE_GRACE
    );
    assert_eq!(resolved.mainline().unwrap().bootstrap(), [v4(TWO)]);
    assert!(resolved.bootstrap_dns_downgrades().is_empty());
    assert_eq!(
        resolved.bootstrap_start_notes(),
        [BootstrapStartNote::EncryptedGivenUp]
    );
}

#[tokio::test(start_paused = true)]
async fn a_system_answer_never_cuts_off_a_pending_encrypted_lookup() {
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let resolved = resolve_auto_with(
        &two_names("auto"),
        started + RESOLVE_DEADLINE,
        verified(Script::Refuse, Script::Answer(1_000, TWO), Arc::default()),
        system(Script::Answer(0, ONE), Script::Refuse, &calls),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(started.elapsed(), Duration::from_millis(1_000));
    assert_eq!(resolved.mainline().unwrap().bootstrap(), [v4(ONE), v4(TWO)]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(resolved.bootstrap_start_notes().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_name_given_up_in_the_system_stage_keeps_its_marker_and_line() {
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let resolved = resolve_auto_with(
        &two_names("auto"),
        started + RESOLVE_DEADLINE,
        verified(Script::Answer(0, ONE), Script::Refuse, Arc::default()),
        system(Script::Refuse, Script::Silent, &calls),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(started.elapsed(), RESOLVE_GRACE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(resolved.bootstrap_dns_downgrades().len(), 1);
    assert!(!resolved.bootstrap_dns_downgrades()[0].answered);
    assert_eq!(
        lines_of(&resolved),
        ["shaar: bootstrap-dns-given-up stage=system role=client"]
    );
}

#[tokio::test(start_paused = true)]
async fn the_system_mode_gives_up_a_silent_name_too() {
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let resolved = resolve_with(
        &two_names("system"),
        started + RESOLVE_DEADLINE,
        system(Script::Silent, Script::Answer(0, TWO), &calls),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(started.elapsed(), RESOLVE_GRACE);
    assert_eq!(resolved.mainline().unwrap().bootstrap(), [v4(TWO)]);
    assert_eq!(
        resolved.bootstrap_start_notes(),
        [BootstrapStartNote::SystemGivenUp]
    );
}

/// Regression: beside a configured number a silent name held the start for its whole budgets,
/// 5 s and in `auto` 10 s.
#[tokio::test(start_paused = true)]
async fn a_silent_name_beside_a_number_is_given_up_after_the_numeric_grace_in_every_mode() {
    let hosts = ["one.example:6881", "192.0.2.10:6881"];
    for mode in ["verified", "system", "auto"] {
        let settings = network(mode, &hosts);
        let calls = AtomicU32::new(0);
        let started = Instant::now();
        let until = started + RESOLVE_DEADLINE;
        let encrypted = verified(Script::Silent, Script::Silent, Arc::default());
        let plain = system(Script::Silent, Script::Silent, &calls);
        let resolved = match mode {
            "verified" => resolve_verified_with(&settings, until, encrypted).await,
            "system" => resolve_with(&settings, until, plain).await,
            _ => resolve_auto_with(&settings, until, encrypted, plain).await,
        };
        let resolved = resolved.unwrap().unwrap();
        assert_eq!(started.elapsed(), NUMERIC_GRACE, "{mode}");
        let number = v4([192, 0, 2, 10]);
        assert_eq!(resolved.mainline().unwrap().bootstrap(), [number], "{mode}");
        assert_eq!(resolved.bootstrap_start_notes().len(), 1, "{mode}");
    }
}

/// A number may be dead: a name of ordinary speed still joins it, and its answer does not
/// lengthen the wait for the others.
#[tokio::test(start_paused = true)]
async fn a_slower_name_still_joins_a_number() {
    let settings = network(
        "verified",
        &["one.example:6881", "two.example:6881", "192.0.2.10:6881"],
    );
    let started = Instant::now();
    let resolved = resolve_verified_with(
        &settings,
        started + RESOLVE_DEADLINE,
        verified(Script::Answer(1_200, ONE), Script::Silent, Arc::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(started.elapsed(), NUMERIC_GRACE);
    let number = v4([192, 0, 2, 10]);
    assert_eq!(resolved.mainline().unwrap().bootstrap(), [number, v4(ONE)]);
}

#[tokio::test(start_paused = true)]
async fn all_names_silent_use_both_budgets_and_keep_the_typed_error() {
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let error = resolve_auto_with(
        &two_names("auto"),
        started + RESOLVE_DEADLINE,
        verified(Script::Silent, Script::Silent, Arc::default()),
        system(Script::Silent, Script::Silent, &calls),
    )
    .await
    .unwrap_err();
    assert_eq!(
        started.elapsed(),
        RESOLVE_DEADLINE + SYSTEM_RESOLVE_DEADLINE
    );
    assert_eq!(
        error,
        StartupError::BootstrapDnsLastResort {
            verified: BootstrapDnsFailure::Deadline,
            system: BootstrapSystemFailure::Deadline,
        }
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_stop_in_the_middle_drops_every_lookup_at_once() {
    let gone = Arc::new(AtomicU32::new(0));
    let settings = two_names("auto");
    let calls = AtomicU32::new(0);
    let started = Instant::now();
    let stopped = tokio::time::timeout(
        Duration::from_secs(1),
        resolve_auto_with(
            &settings,
            started + RESOLVE_DEADLINE,
            verified(Script::Silent, Script::Silent, Arc::clone(&gone)),
            system(Script::Silent, Script::Silent, &calls),
        ),
    )
    .await;
    assert!(stopped.is_err());
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(gone.load(Ordering::SeqCst), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

fn unique_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "shaar-warm-start-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("test directory");
    dir
}

/// A cache of `count` public nodes verified `age_secs` ago.
fn warm_dir(tag: &str, count: u8, age_secs: u64) -> PathBuf {
    let dir = unique_dir(tag);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let entries: Vec<Stored> = (1..=count)
        .map(|last| Stored {
            address: v4([93, 184, 216, last]),
            verified_at_secs: now - age_secs,
        })
        .collect();
    warm_cache::write_cache(
        &warm_cache::default_path(&dir),
        &entries,
        AddressPolicy::PublicOnly,
    )
    .expect("warm cache fixture");
    dir
}

fn unresolved() -> Result<Option<NetworkSettings>, StartupError> {
    Err(StartupError::BootstrapUnresolved)
}

#[tokio::test]
async fn fresh_warm_nodes_start_the_dht_when_no_name_resolved() {
    let settings = two_names("system");
    let dir = warm_dir("fresh", 6, 60);
    let resolved = warm_start(Some(&settings), unresolved(), Some(dir.clone()))
        .await
        .unwrap()
        .unwrap();
    let mainline = resolved.mainline().unwrap();
    assert_eq!(mainline.bootstrap().len(), 4, "the actor's bootstrap bound");
    assert!(mainline.hosts().is_empty());
    assert_eq!(
        lines_of(&resolved),
        ["shaar: bootstrap-warm-start nodes=4 role=client"]
    );
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[tokio::test]
async fn without_fresh_warm_nodes_or_in_the_strict_mode_the_error_stays() {
    let settings = two_names("auto");
    let stale = warm_dir("stale", 2, warm_cache::MAX_AGE_SECS + 60);
    let empty = unique_dir("empty");
    for dir in [None, Some(stale.clone()), Some(empty.clone())] {
        let outcome = warm_start(Some(&settings), unresolved(), dir).await;
        assert_eq!(outcome, unresolved());
    }
    let fresh = warm_dir("strict", 2, 60);
    let strict = Err(StartupError::BootstrapDns(BootstrapDnsFailure::NoQuorum));
    let outcome = warm_start(Some(&settings), strict.clone(), Some(fresh.clone())).await;
    assert_eq!(outcome, strict);
    for dir in [stale, empty, fresh] {
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
