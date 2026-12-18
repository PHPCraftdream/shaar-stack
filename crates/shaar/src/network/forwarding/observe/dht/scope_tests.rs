//! Isolated-process regressions for the scoped DHT trace (leaf SDK-TRACING-HOST-1): an
//! actor-origin library event must reach the dispatcher handed to the library, whether or not
//! the host installed its own global subscriber first, and must never reach that global one.
//! Each order runs in its own child process so the parent test process never initializes a
//! global subscriber.

use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::network::observe::{SinkHandle, install_sink};

const HOST_FIRST_CHILD: &str =
    "network::forwarding::observe::dht::scope_tests::dht_scope_host_first_child";
const SDK_FIRST_CHILD: &str =
    "network::forwarding::observe::dht::scope_tests::dht_scope_sdk_first_child";

/// The child-process role marker, set by `run_child` and asserted by the child body so the
/// ignored child tests can never run with the wrong order (or by accident, unset).
const CHILD_ENV: &str = "SHAAR_DHT_SCOPE_CHILD";

/// Event messages seen by a capturing subscriber, tagged with its role.
#[derive(Clone, Default)]
struct Captures(Arc<Mutex<Vec<String>>>);

impl Captures {
    fn push(&self, line: String) {
        self.0.lock().unwrap().push(line);
    }

    fn snapshot(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

struct Line {
    message: String,
}

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let formatted = format!("{value:?}");
            self.message = formatted
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(&formatted)
                .to_owned();
        }
    }
}

/// A subscriber that records every event message, used for the host-side global subscriber
/// and for one-off spot checks.
struct Capturing(Captures, &'static str);

impl Subscriber for Capturing {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut line = Line {
            message: String::new(),
        };
        event.record(&mut line);
        self.0.push(format!("{}:{}", self.1, line.message));
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// A capturing product sink, installed on the child's thread so the dispatcher's
/// `emit` observes lines through the actual product sink path.
fn capturing_sink(captures: Captures) -> SinkHandle {
    SinkHandle::new(move |line: &str| captures.push(line.to_owned()))
}

/// The child body starts the product RuntimeOwner using its controlled test constructor and
/// completes a real fixture-backed GET before inspecting the host and SDK trace routes.
///
/// Real time on purpose: a paused clock would auto-advance while the runtime waits for real
/// UDP and expire the lookup deadline; the fixture's receipt drives synchronization.
async fn child_body(host_first: bool) {
    // The child must be the process this order was spawned for.
    let expected_role = if host_first { "host" } else { "sdk" };
    assert_eq!(
        std::env::var(CHILD_ENV).as_deref(),
        Ok(expected_role),
        "child must run with {CHILD_ENV}={expected_role}"
    );
    let host = Captures::default();
    let mut global_installed = false;
    if host_first {
        // Host-first order: the host installs its global subscriber before owner startup.
        tracing::subscriber::set_global_default(Capturing(host.clone(), "host"))
            .expect("the host installs its global subscriber first");
        global_installed = true;
    }
    let traced = Captures::default();
    install_sink(Some(capturing_sink(traced.clone())));
    let mut peer = crate::native_discovery::runtime::owner::LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap) = peer.address else {
        panic!("IPv4 bootstrap fixture");
    };
    let mut owner = crate::native_discovery::runtime::owner::RuntimeOwner::start_scoped_test(
        crate::identity::Identity::from_seed([0x71; 32]),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[bootstrap],
    )
    .await
    .expect("actual product RuntimeOwner");
    // Order invariant: in host-first mode the global subscriber already exists when the
    // traced owner starts; in SDK-first mode it is installed only after startup.
    assert_eq!(
        global_installed, host_first,
        "the global subscriber must exist before owner startup exactly in host-first order"
    );
    if !host_first {
        tracing::subscriber::set_global_default(Capturing(host.clone(), "host"))
            .expect("the SDK-first child installs its global subscriber after owner startup");
    }
    // Exactly one sentinel event goes to the host global, after owner startup, proving it is
    // live in both orders.
    tracing::info!(target: "shaar_scope_sentinel", "host sentinel");
    let target = {
        let identity = crate::identity::Identity::from_seed([0xA1; 32]);
        iroh_base::EndpointId::from_bytes(&identity.public_key_bytes()).expect("target key")
    };
    let query = async {
        let (source, transaction) = peer
            .capture_get(n0_mainline::MutableItem::target_from_key(
                target.as_bytes(),
                None,
            ))
            .await;
        peer.reply_empty_get(source, &transaction).await;
    };
    let resolution = owner.resolve_until(
        target,
        tokio::time::Instant::now() + Duration::from_secs(10),
    );
    let (resolved, query_done) = tokio::join!(
        resolution,
        tokio::time::timeout(Duration::from_secs(10), query)
    );
    query_done.expect("the GET reached the loopback peer");
    assert!(
        crate::native_discovery::runtime::owner::is_cache_miss(&resolved),
        "an empty loopback GET is the typed cache miss"
    );
    owner.close().await.expect("runtime owner joined");
    install_sink(None);
    let lines = traced.snapshot();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("shaar: dht query-done t=")),
        "completed actor query must reach the SDK sink: {lines:?}"
    );
    let host_lines = host.snapshot();
    // This test validates the scoped library event handed to the dispatcher; it does not
    // exercise the classification vote pair. The host global must have seen the sentinel
    // exactly once and never any DHT library event.
    assert_eq!(
        host_lines
            .iter()
            .filter(|line| *line == "host:host sentinel")
            .count(),
        1,
        "the host global subscriber must see exactly one raw sentinel: {host_lines:?}"
    );
    assert!(
        host_lines.iter().all(|line| line == "host:host sentinel"),
        "host must never see an actor-origin DHT message: {host_lines:?}"
    );
}

fn run_child(name: &str, host_first: bool) {
    let executable = std::env::current_exe().expect("locate the test harness executable");
    let output = Command::new(&executable)
        .args(["--ignored", "--exact", name, "--nocapture"])
        .env(CHILD_ENV, if host_first { "host" } else { "sdk" })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary = stdout
        .lines()
        .find(|line| line.contains(" passed;") && line.contains(" failed;"));
    assert!(
        output.status.success()
            && summary.is_some_and(|line| line
                .trim_start()
                .starts_with("test result: ok. 1 passed; 0 failed;")),
        "child {name} did not run exactly one passing test (status={}): stdout={stdout}; stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn the_scoped_dispatcher_wins_when_the_host_installed_its_global_first() {
    run_child(HOST_FIRST_CHILD, true);
}

#[test]
fn the_scoped_dispatcher_wins_without_any_host_global_subscriber() {
    run_child(SDK_FIRST_CHILD, false);
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn dht_scope_host_first_child() {
    child_body(true).await;
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn dht_scope_sdk_first_child() {
    child_body(false).await;
}
