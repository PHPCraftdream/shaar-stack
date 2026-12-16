#![forbid(unsafe_code)]
//! CI-only product-side driver for the detached composed SDK consumer
//! (`examples/composed.rs`, built by the detached-consumer recipe). The driver
//! owns the whole topology: two distinct, continuously held loopback Mainline
//! UDP responders and two distinct, unlinked Yggdrasil transit cores, one per
//! role. It launches the prebuilt detached executable, captures and validates
//! the actual signed Server PUT, arms the Client responder with that exact
//! record, observes the key-only Client GET on its own responder, and requires
//! the exact authenticated handler exchange plus a clean joined role shutdown
//! in the child. Budget, as absolute deadlines armed at the very start of
//! `run`: 60 s for setup, publication, discovery and exchange; 45 s teardown
//! for the child's exit and final markers; 15 s forced reap; ONE shared
//! cleanup deadline of `scenario_deadline + 45 s + 15 s` covering the stderr
//! collector join, the responder joins and both transit closes, so the
//! ceiling is 120 s whenever every bounded stage holds. Honest limitation:
//! `start_transit` (a non-cancel-safe `YggTransport::start` with a bounded
//! retry loop) is deliberately NOT timeout-wrapped and remains unbounded by
//! design; the outer GNU `timeout` in run.sh (119 s term + 1 s kill grace,
//! at most 120 s total) is the hard wall. A force kill is failure.

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use n0_mainline::Id;
use shaar::PeerKey;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use super::dht::{capture_publication, owned_addresses, require_owned_addresses};
use super::mainline_fixture::LoopbackPeer;

const SCENARIO: Duration = Duration::from_secs(60);
const TEARDOWN: Duration = Duration::from_secs(45);
const REAP: Duration = Duration::from_secs(15);
const MAX_PIPE_LINE: usize = 256;
const EXE_VARIABLE: &str = "SHAAR_SDK_COMPOSED_EXE";
const KEYS_PREFIX: &str = "KEYS ";
const GO: &str = "GO\n";
const APP_OK: &str = "SDK_CONSUMER_COMPOSED_APP_OK";
const EXCHANGE_OK: &str = "SDK_CONSUMER_COMPOSED_EXCHANGE_OK";
/// The exact path line the child must emit once, BEFORE `EXCHANGE_OK`.
const PATH_LINE: &str = "SDK_CONSUMER_COMPOSED_PATH=native";
/// Any line starting with this prefix is a path line; only the exact
/// `PATH_LINE` value is accepted, and only once, before `EXCHANGE_OK`.
const PATH_LINE_PREFIX: &str = "SDK_CONSUMER_COMPOSED_PATH=";
const DRIVER_OK: &str = "SDK_CONSUMER_COMPOSED_OK";

#[tokio::test]
#[ignore = "requires the detached composed SDK example executable"]
async fn detached_key_only_handler() {
    run().await.expect("detached composed SDK consumer driver");
}

/// cancel-safe: NO — a timed-out driver tears the topology down and fails.
async fn run() -> Result<(), String> {
    // The absolute clock is armed BEFORE any env read or setup work: no unbounded stage may escape.
    let scenario_deadline = Instant::now() + SCENARIO;
    let teardown_deadline = scenario_deadline + TEARDOWN;
    let cleanup_deadline = scenario_deadline + TEARDOWN + REAP;
    let executable = std::env::var(EXE_VARIABLE)
        .map_err(|_| format!("{EXE_VARIABLE} must hold the built example path"))?;
    // Interface enumeration is bounded by the scenario budget, failing closed.
    let owned = owned_addresses(scenario_deadline).await?;
    // Two distinct transit cores: different keys, different loopback
    // listeners, no link. `YggTransport::start` is NOT cancel-safe, so it is
    // deliberately NOT timeout-wrapped (unbounded by design); the outer GNU
    // `timeout` in run.sh is the hard wall. Any transit that DID start is
    // explicitly closed when later setup fails.
    let (server_transit, server_uri) = super::start_transit([0xa5; 32]).await?;
    let (client_transit, client_uri) = match super::start_transit([0xa6; 32]).await {
        Ok(started) => started,
        Err(error) => {
            // Bounded by the ABSOLUTE teardown deadline from run entry, so the
            // error cleanup cannot extend past the 60+45+15 s budget.
            match timeout_at(teardown_deadline, server_transit.close()).await {
                Ok(Ok(())) => {}
                Ok(Err(close_error)) => {
                    return Err(format!(
                        "Client transit startup failed: {error}; \
                     Server transit close failed: {close_error}"
                    ));
                }
                Err(_) => {
                    return Err(format!(
                        "Client transit startup failed: {error}; Server transit close deadline"
                    ));
                }
            }
            // Server close succeeded; the Client startup error is still fatal.
            return Err(format!("Client transit startup failed: {error}"));
        }
    };
    let server_peer = LoopbackPeer::bind().await;
    let client_peer = LoopbackPeer::bind().await;
    let (server_responder, client_responder) = (server_peer.address, client_peer.address);
    // Responder loop handles, armed inside the scenario, joined in teardown.
    let mut server_loop: Option<JoinHandle<()>> = None;
    let mut client_loop: Option<JoinHandle<()>> = None;
    // One shared absolute cleanup deadline: stderr collector join, responder
    // joins and transit closes all finish by `scenario_deadline + TEARDOWN +
    // REAP` — worst case 120 s. The top-of-run deadlines are the ONLY ones.
    let outcome = scenario(
        &executable,
        server_responder,
        client_responder,
        &server_uri,
        &client_uri,
        owned,
        scenario_deadline,
        teardown_deadline,
        cleanup_deadline,
        server_peer,
        client_peer,
        &mut server_loop,
        &mut client_loop,
    )
    .await;
    // Both responder loops are aborted and joined, both transit cores closed,
    // all four awaited under the SAME shared cleanup deadline; every result
    // is checked. Cancelled joins are expected only for the deliberately-
    // aborted responder loops; other join results are errors.
    let teardown = async {
        let (server_joined, client_joined, server_closed, client_closed) = tokio::join!(
            join_loop(server_loop.take(), "Server responder"),
            join_loop(client_loop.take(), "Client responder"),
            server_transit.close(),
            client_transit.close(),
        );
        let mut failures = Vec::<String>::new();
        if let Err(error) = server_joined {
            failures.push(error);
        }
        if let Err(error) = client_joined {
            failures.push(error);
        }
        if let Err(error) = server_closed {
            failures.push(format!("Server transit close: {error}"));
        }
        if let Err(error) = client_closed {
            failures.push(format!("Client transit close: {error}"));
        }
        if failures.is_empty() {
            Ok::<(), String>(())
        } else {
            Err(failures.join("; "))
        }
    };
    let teardown = match timeout_at(cleanup_deadline, teardown).await {
        Ok(result) => result,
        Err(_) => Err("composed detached teardown missed the shared cleanup deadline".to_owned()),
    };
    // The FIRST scenario failure stays the leading message; a teardown failure
    // is appended, never hiding it. Receipt printed only when BOTH succeed.
    let combined = match (outcome, teardown) {
        (Err(outcome_error), Err(teardown_error)) => {
            Err(format!("{outcome_error}; teardown: {teardown_error}"))
        }
        (Err(outcome_error), Ok(())) => Err(outcome_error),
        (Ok(_path), Err(teardown_error)) => Err(format!(
            "teardown failed after a successful scenario: {teardown_error}"
        )),
        (Ok(path), Ok(())) => Ok(path),
    };
    let path = combined?;
    // The path is relayed to CI output only after the WHOLE scenario and
    // teardown have succeeded, and only once, immediately before the receipt.
    // `path` is the validated child line, already carrying its prefix: print it verbatim.
    println!("{path}");
    println!("{DRIVER_OK}");
    Ok(())
}

/// One child process, one bounded KEYS handshake, one captured record, one GO,
/// one replayed GET, one exact exchange, one joined child shutdown. Every stage
/// is bounded by the shared absolute deadlines; the future is never cancelled:
/// every post-spawn path either observed a normal exit or hands the child to
/// `fail_child` (grace, then kill + reap by the final cleanup deadline); the
/// FIRST scenario failure survives later teardown/reap failures.
#[allow(clippy::too_many_arguments)]
async fn scenario(
    executable: &str,
    server_responder: SocketAddr,
    client_responder: SocketAddr,
    server_uri: &str,
    client_uri: &str,
    owned: HashSet<IpAddr>,
    scenario_deadline: Instant,
    teardown_deadline: Instant,
    cleanup_deadline: Instant,
    server_peer: LoopbackPeer,
    client_peer: LoopbackPeer,
    server_loop: &mut Option<JoinHandle<()>>,
    client_loop: &mut Option<JoinHandle<()>>,
) -> Result<String, String> {
    // Only spawn failure returns directly: pipe errors after a successful
    // spawn route through the bounded graceful wait, then kill + reap below.
    let mut child = Command::new(executable)
        .args([
            server_responder.to_string(),
            client_responder.to_string(),
            server_uri.to_owned(),
            client_uri.to_owned(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // A cancelled or failing scenario never leaks the example process.
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("detached example spawn failed: {error}"))?;
    let mut stdin = match child.stdin.take() {
        Some(pipe) => Some(pipe),
        None => {
            return Err(fail_child(
                &mut child,
                "child stdin is not piped".to_owned(),
                teardown_deadline,
                cleanup_deadline,
            )
            .await);
        }
    };
    let stdout = match child.stdout.take() {
        Some(pipe) => pipe,
        // Close the taken stdin so the child sees EOF during its grace window.
        None => {
            drop(stdin.take());
            return Err(fail_child(
                &mut child,
                "child stdout is not piped".to_owned(),
                teardown_deadline,
                cleanup_deadline,
            )
            .await);
        }
    };
    let stderr = match child.stderr.take() {
        Some(pipe) => pipe,
        None => {
            drop(stdin.take());
            return Err(fail_child(
                &mut child,
                "child stderr is not piped".to_owned(),
                teardown_deadline,
                cleanup_deadline,
            )
            .await);
        }
    };
    let diagnostics = tokio::task::spawn(collect_lines(stderr));
    let mut reader = BufReader::new(stdout);
    let (mut outcome, exited, path) = drive(
        &mut child,
        stdin,
        &mut reader,
        owned,
        scenario_deadline,
        teardown_deadline,
        server_peer,
        client_peer,
        server_loop,
        client_loop,
    )
    .await;
    // The command pipe stays open across the GET capture, the replay and the
    // EXCHANGE_OK read; it closes early on the normal path (right after the
    // marker) or when drive returns on an error path; then grace until the
    // teardown deadline, kill + reap bounded by the final deadline.
    if !exited {
        let message = outcome
            .clone()
            .err()
            .unwrap_or_else(|| "scenario ended without observing the child exit".to_owned());
        outcome = Err(fail_child(&mut child, message, teardown_deadline, cleanup_deadline).await);
    }
    // Pipes reach EOF once the child is gone; the collector join is collected as a Result, never via `?`: the FIRST scenario failure leads when both fail; the child stderr is printed whenever it was collected, so a failed run names its own cause.
    let collector = match timeout_at(cleanup_deadline, diagnostics).await {
        Ok(joined) => joined.map_err(|error| format!("child stderr collector join: {error}")),
        Err(_) => Err("child stderr collector missed its drain deadline".to_owned()),
    };
    match (outcome, collector) {
        (Err(outcome_error), Err(collector_error)) => {
            Err(format!("{outcome_error}; collector: {collector_error}"))
        }
        (Err(outcome_error), Ok(diagnostics)) => {
            for diagnostic in &diagnostics {
                eprintln!("detached example stderr: {diagnostic}");
            }
            Err(outcome_error)
        }
        (Ok(()), Err(collector_error)) => Err(collector_error),
        (Ok(()), Ok(diagnostics)) => {
            for diagnostic in &diagnostics {
                eprintln!("detached example stderr: {diagnostic}");
            }
            // The validated path line, relayed only on complete success.
            path.ok_or_else(|| "scenario succeeded without a validated path line".to_owned())
        }
    }
}

/// The scenario steps, from KEYS to the marker checks, owned child stdin
/// included. Exchange/discovery — receiving exactly one flushed `EXCHANGE_OK`
/// preceded by exactly one flushed `SDK_CONSUMER_COMPOSED_PATH=native` line —
/// is bounded by the ONE scenario deadline; the future is never cancelled:
/// it completes and lets the caller reap. Normal exit and `APP_OK` are allowed
/// through the TEARDOWN deadline. The second result says a normal exit seen;
/// the third is the validated path line (`Some` only when exactly one path
/// line arrived before the exchange marker).
#[allow(clippy::too_many_arguments)]
async fn drive(
    child: &mut Child,
    stdin: Option<ChildStdin>,
    reader: &mut BufReader<ChildStdout>,
    owned: HashSet<IpAddr>,
    deadline: Instant,
    teardown_deadline: Instant,
    mut server_peer: LoopbackPeer,
    mut client_peer: LoopbackPeer,
    server_loop: &mut Option<JoinHandle<()>>,
    client_loop: &mut Option<JoinHandle<()>>,
) -> (Result<(), String>, bool, Option<String>) {
    // The parent's command pipe is OWNED here for the whole drive: open across capture/replay/EXCHANGE_OK; closed early after the marker (normal path) or on each error return.
    let mut stdin = stdin;
    let mut exited = false;
    let mut path: Option<String> = None;
    let outcome = async {
        let keys_line = match timeout_at(deadline, keys_line(reader)).await {
            Ok(result) => result,
            Err(_) => return Err("no KEYS line before the 60 s scenario deadline".to_owned()),
        }?;
        let (server_key, _client_key) = parse_keys(&keys_line)?;
        let (captured, addresses) = match timeout_at(
            deadline,
            capture_publication(&mut server_peer, server_key.as_bytes(), remaining(deadline)),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                return Err("no signed Server PUT before the 60 s scenario deadline".to_owned());
            }
        }?;
        // Fail closed before arming responder loops or the Client: every signed candidate address must be loopback or runner-owned.
        require_owned_addresses(&addresses, &owned)?;
        let target = captured.target();
        // From now on the Server responder OWNS its socket and serves
        // ancillary queries and repeat PUT acknowledgements concurrently; it
        // never returns the record.
        arm_loop(server_loop, serve_ancillary(server_peer, target));
        // The pipe stays OPEN after the flushed `GO\n` until EXCHANGE_OK (or an error return) closes it.
        let pipe = stdin.as_mut().ok_or("child command pipe already closed")?;
        match timeout_at(deadline, async {
            pipe.write_all(GO.as_bytes()).await?;
            pipe.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(format!("GO command write failed: {error}")),
            Err(_) => {
                return Err("GO command write missed the 60 s scenario deadline".to_owned());
            }
        }
        // The Client key-only GET must arrive on its own responder, never on
        // the Server's; capture_get skips unrelated queries and repeat PUTs.
        let (source, transaction) =
            match timeout_at(deadline, client_peer.capture_get(target)).await {
                Ok((source, transaction)) => (source, transaction),
                Err(_) => {
                    return Err(
                        "no service-key GET on the Client responder before the deadline".to_owned(),
                    );
                }
            };
        if !source.ip().is_loopback() || source.port() == 0 {
            return Err("Client GET source is not an owned loopback endpoint".to_owned());
        }
        // One replay to the observed source/transaction; the retained record is marked replied only after this send completes.
        let record = Arc::new(captured);
        if timeout_at(deadline, record.reply(&client_peer, source, &transaction))
            .await
            .is_err()
        {
            return Err("Client GET replay missed the 60 s scenario deadline".to_owned());
        }
        // Keep serving the record for Client retries until shutdown; the Client responder task owns its socket.
        arm_loop(client_loop, serve_record(client_peer, record));
        // The child emits exactly one flushed path line (`native`) then one
        // flushed `EXCHANGE_OK` marker before stopping its roles.
        let mut exchange_markers = 0_usize;
        loop {
            let line = match timeout_at(deadline, bounded_line(reader)).await {
                Ok(line) => line?,
                Err(_) => {
                    return Err(
                        "no EXCHANGE_OK marker before the 60 s scenario deadline".to_owned()
                    );
                }
            };
            let Some(line) = line else {
                return Err("child closed stdout before the EXCHANGE_OK marker".to_owned());
            };
            // Strict exact match: a whitespace-indented prefixed line is detected and rejected as malformed.
            let is_path_prefixed = line.starts_with(PATH_LINE_PREFIX)
                || line.trim_start().starts_with(PATH_LINE_PREFIX);
            if is_path_prefixed {
                if line != PATH_LINE {
                    return Err(
                        "child emitted a path line with a value other than `native`".to_owned()
                    );
                }
                if path.is_some() {
                    return Err("child emitted more than one path line".to_owned());
                }
                path = Some(line);
                continue;
            }
            if line.trim() == EXCHANGE_OK {
                if path.is_none() {
                    return Err(
                        "child emitted EXCHANGE_OK without a preceding path line".to_owned()
                    );
                }
                exchange_markers += 1;
                if exchange_markers > 1 {
                    return Err("child emitted more than one EXCHANGE_OK marker".to_owned());
                }
                break;
            }
        }
        // Normal child exit is allowed through the teardown deadline, not the
        // scenario deadline. The parent closes the command pipe NOW: the
        // exact-exchange marker was read and the child has already disabled
        // its EOF watcher before requesting role stops, so closing avoids a
        // lingering stdin read/task in the child (structural mitigation only;
        // no runtime behavior is asserted as confirmed).
        drop(stdin.take());
        let status = match timeout_at(teardown_deadline, child.wait()).await {
            Ok(status) => status.map_err(|error| format!("child wait failed: {error}"))?,
            Err(_) => return Err("detached example missed its teardown deadline".to_owned()),
        };
        exited = true;
        if !status.success() {
            return Err("detached example did not exit successfully".to_owned());
        }
        let marker_lines = match timeout_at(teardown_deadline, drain_lines(reader)).await {
            Ok(lines) => lines,
            Err(_) => return Err("child stdout drain missed its teardown deadline".to_owned()),
        };
        exchange_markers += marker_lines
            .iter()
            .filter(|line| line.trim() == EXCHANGE_OK)
            .count();
        if exchange_markers != 1 {
            return Err(format!(
                "child emitted {exchange_markers} EXCHANGE_OK markers, expected exactly one"
            ));
        }
        // Exactly one path line total: none after the marker,
        if marker_lines.iter().any(|line| {
            line.starts_with(PATH_LINE_PREFIX) || line.trim_start().starts_with(PATH_LINE_PREFIX)
        }) {
            return Err("child emitted a path line after the EXCHANGE_OK marker".to_owned());
        }
        // Exactly one path line before the marker, already validated above.
        if path.as_deref() != Some(PATH_LINE) {
            return Err("no validated path line before the EXCHANGE_OK marker".to_owned());
        }
        let markers = marker_lines
            .iter()
            .filter(|line| line.trim() == APP_OK)
            .count();
        if markers != 1 {
            return Err(format!(
                "child emitted {markers} success markers, expected exactly one"
            ));
        }
        Ok(())
    }
    .await;
    // Closed on every path: early on the normal path (after EXCHANGE_OK);
    // error returns close it here. Ownership ends here.
    drop(stdin);
    (outcome, exited, path)
}

/// Remaining time against one absolute deadline; never negative.
fn remaining(deadline: Instant) -> Duration {
    let now = Instant::now();
    if deadline > now {
        deadline - now
    } else {
        Duration::ZERO
    }
}

/// Bounded child failure: grace until the teardown deadline to observe the
/// parent-closed command stdin; a grace timeout OR wait error triggers
/// start_kill + reap by the retained Child (PID) within `reap_deadline`.
async fn fail_child(
    child: &mut Child,
    message: String,
    teardown_deadline: Instant,
    reap_deadline: Instant,
) -> String {
    let mut message = message;
    match timeout_at(teardown_deadline, child.wait()).await {
        // A graceful non-success status is an already-reaped failure: no kill.
        Ok(Ok(status)) if status.success() => {}
        Ok(Ok(_)) => message.push_str("; graceful child exit was not successful"),
        other => {
            if let Ok(Err(error)) = other {
                message.push_str(&format!("; child wait failed: {error}"));
            } else {
                message.push_str("; grace deadline missed before the child exit");
            }
            let _ = child.start_kill();
            match timeout_at(reap_deadline, child.wait()).await {
                Ok(Ok(status)) if !status.success() => {
                    message.push_str("; forced child exit was not successful")
                }
                Ok(Ok(_)) => message.push_str("; the child required a force kill"),
                Ok(Err(error)) => {
                    message.push_str(&format!("; reaping the killed child failed: {error}"))
                }
                Err(_) => {
                    message.push_str("; the killed child was not reaped by the final deadline")
                }
            }
        }
    }
    message
}

/// Stores one responder loop handle for the joined teardown. Synchronous: no
/// lock, no await, and the handle slot lives in the caller's `run` frame.
fn arm_loop(slot: &mut Option<JoinHandle<()>>, task: impl Future<Output = ()> + Send + 'static) {
    if slot.replace(tokio::task::spawn(task)).is_some() {
        panic!("responder loop armed twice");
    }
}

/// Aborts and joins one responder loop, if one was armed. A cancelled join
/// is the EXPECTED result of the deliberate parent abort; a panic or any
/// other join error is reported as a failure. No inner timeout: the shared
/// cleanup deadline around the whole teardown is the only bound.
async fn join_loop(handle: Option<JoinHandle<()>>, label: &str) -> Result<(), String> {
    let Some(handle) = handle else {
        return Ok(());
    };
    handle.abort();
    match handle.await {
        Ok(()) => Ok(()),
        Err(error) if error.is_cancelled() => Ok(()),
        Err(error) => Err(format!("{label} responder join: {error}")),
    }
}

/// Ancillary Server responder service: capture_get answers pings, lookups and
/// repeat PUTs; a service-key GET on this socket is answered empty, so the
/// service record is never returned on the Server side. The task exclusively
/// owns the socket: no lock guard is held across any await.
async fn serve_ancillary(mut peer: LoopbackPeer, target: Id) {
    loop {
        let (source, transaction) = peer.capture_get(target).await;
        peer.reply_empty_get(source, &transaction).await;
    }
}

/// Client responder service: the captured immutable record, unchanged, to the
/// observed source and transaction of every matching GET. The task
/// exclusively owns the socket: no lock guard is held across any await.
async fn serve_record(mut peer: LoopbackPeer, record: Arc<super::dht::CapturedRecord>) {
    loop {
        let (source, transaction) = peer.capture_get(record.target()).await;
        record.reply(&peer, source, &transaction).await;
    }
}

/// The first bounded stdout line that is the flushed KEYS handshake; every
/// line is capped at `MAX_PIPE_LINE` bytes while reading. Protocol unchanged.
async fn keys_line(reader: &mut BufReader<ChildStdout>) -> Result<String, String> {
    loop {
        match bounded_line(reader).await? {
            Some(line) if line.starts_with(KEYS_PREFIX) => return Ok(line),
            Some(line) if line.trim_start().starts_with(PATH_LINE_PREFIX) => {
                return Err("child emitted a path line before the KEYS line".to_owned());
            }
            Some(_) => continue,
            None => return Err("child closed stdout before the KEYS line".to_owned()),
        }
    }
}

/// One bounded stdout line, read byte-by-byte through the buffered reader:
/// the read stops as soon as more than `MAX_PIPE_LINE` bytes are consumed, so
/// no unbounded single line is ever buffered. `Ok(None)` is EOF between lines.
async fn bounded_line(reader: &mut BufReader<ChildStdout>) -> Result<Option<String>, String> {
    let mut buffer = Vec::new();
    loop {
        let byte = match reader.read_u8().await {
            Ok(byte) => byte,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                if buffer.is_empty() {
                    return Ok(None);
                }
                return Err("child stdout line ended without a newline".to_owned());
            }
            Err(error) => return Err(format!("child stdout read failed: {error}")),
        };
        buffer.push(byte);
        if buffer.len() > MAX_PIPE_LINE {
            return Err("child stdout line exceeds the 256-byte pipe bound".to_owned());
        }
        if byte == b'\n' {
            buffer.pop();
            if buffer.last() == Some(&b'\r') {
                buffer.pop();
            }
            return String::from_utf8(buffer)
                .map(Some)
                .map_err(|_| "child stdout line is not UTF-8".to_owned());
        }
    }
}

/// Remaining bounded stdout lines until EOF, after the child exit. An
/// overlong or non-UTF-8 line fails closed: the marker check below then
/// cannot see a success receipt.
async fn drain_lines(reader: &mut BufReader<ChildStdout>) -> Vec<String> {
    let mut collected = Vec::new();
    loop {
        match bounded_line(reader).await {
            Ok(Some(line)) => collected.push(line),
            Ok(None) => break,
            Err(_) => {
                // Fail closed: no success lines survive a malformed stdout, so
                // the exact marker check below fails even if APP_OK appeared
                // before the malformed line.
                collected.clear();
                break;
            }
        }
    }
    collected
}

/// Bounded stderr collection; the child cannot deadlock on a full pipe.
async fn collect_lines(stderr: tokio::process::ChildStderr) -> Vec<String> {
    let mut lines = BufReader::new(stderr).lines();
    let mut collected = Vec::new();
    while let Ok(Some(line)) = lines.next_line().await {
        if collected.len() < 256 {
            collected.push(line);
        }
    }
    collected
}

/// Exactly one `KEYS <server> <client>` payload with two distinct keys.
fn parse_keys(line: &str) -> Result<(PeerKey, PeerKey), String> {
    let payload = line
        .strip_prefix(KEYS_PREFIX)
        .ok_or("line is not the KEYS line")?;
    let mut fields = payload.split_whitespace();
    let server = fields.next().ok_or("KEYS line lacks the Server key")?;
    let client = fields.next().ok_or("KEYS line lacks the Client key")?;
    if fields.next().is_some() {
        return Err("KEYS line carries extra fields".to_owned());
    }
    let decode = |text: &str| -> Result<[u8; 32], String> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err("KEYS entry is not 64 hex digits".to_owned());
        }
        let mut key = [0_u8; 32];
        for (index, pair) in bytes.chunks(2).enumerate() {
            key[index] = u8::from_str_radix(
                std::str::from_utf8(pair).map_err(|_| "KEYS entry is not UTF-8 hex".to_owned())?,
                16,
            )
            .map_err(|error| format!("KEYS hex decode failed: {error}"))?;
        }
        Ok(key)
    };
    let server_key = PeerKey::from_bytes(decode(server)?)
        .map_err(|error| format!("Server KEYS entry is not a peer key: {error}"))?;
    let client_key = PeerKey::from_bytes(decode(client)?)
        .map_err(|error| format!("Client KEYS entry is not a peer key: {error}"))?;
    if server_key == client_key {
        return Err("KEYS line does not carry two distinct peer keys".to_owned());
    }
    Ok((server_key, client_key))
}
