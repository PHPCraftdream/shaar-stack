#![forbid(unsafe_code)]
//! Detached composed consumer: two fresh identities, Server and Client each on
//! their own Mainline responder and Yggdrasil transit core, no address hint.
//! Protocol with the parent fixture: one flushed `KEYS <server> <client>` line,
//! then wait for `GO` (retaining the command-pipe reader), start the Client
//! only afterwards, race the post-GO exchange and handler settle against
//! parent pipe EOF, emit one flushed `SDK_CONSUMER_COMPOSED_PATH=native`
//! line and then one flushed `SDK_CONSUMER_COMPOSED_EXCHANGE_OK` marker once
//! the exact handler exchange, handler outcome, client traces and
//! tracked-open path are verified (BEFORE the role stops), and finally one
//! success marker after both joined role outcomes.

use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shaar::config::{Fallback, PublishAddress};
use shaar::identity::Identity;
use shaar::network::ServiceStream;
use shaar::{AllowList, Client, Network, NetworkSpec, PeerKey, RunningServer, Server, StreamPath};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

const REQUEST: &[u8] = b"sdk-composed/request\0\xff";
const REPLY: &[u8] = b"sdk-composed/handler\0\xfe";
const APP_OK: &str = "SDK_CONSUMER_COMPOSED_APP_OK";
const EXCHANGE_OK: &str = "SDK_CONSUMER_COMPOSED_EXCHANGE_OK";
/// Bounded telemetry sink: at most this many retained trace lines.
const TRACE_CAP: usize = 256;
/// How long to wait for the handler's successful completion before stop.
const HANDLER_SETTLE: Duration = Duration::from_secs(30);

/// Failure-only diagnostic state (`Arc` members: the closures are `'static`).
struct FailureState {
    stage: Arc<Mutex<&'static str>>,
    trace: Arc<Mutex<Vec<String>>>,
    sink_used: Arc<AtomicBool>,
    entries: Arc<AtomicUsize>,
    started: Instant,
    emitted: AtomicBool,
}

impl FailureState {
    fn new() -> Self {
        Self {
            stage: Arc::new(Mutex::new("not reached")),
            trace: Arc::new(Mutex::new(Vec::new())),
            sink_used: Arc::new(AtomicBool::new(false)),
            entries: Arc::new(AtomicUsize::new(0)),
            started: Instant::now(),
            emitted: AtomicBool::new(false),
        }
    }

    /// Synchronous stage update; the guard never spans an await.
    fn set_stage(&self, value: &'static str) {
        let mut slot = self.stage.lock().unwrap_or_else(|p| p.into_inner());
        *slot = value;
    }
}

/// One bounded failure-only block on stderr, printed at most once: elapsed
/// time, the last stage, the handler count and up to 64 retained Client trace
/// lines of three safe prefix families (each cut to 240 bytes at retention).
/// No keys, payload or error text; green runs print nothing.
fn emit_failure(state: &FailureState) {
    if state.emitted.swap(true, Ordering::SeqCst) {
        return;
    }
    let stage = *state.stage.lock().unwrap_or_else(|p| p.into_inner());
    let invocations = state.entries.load(Ordering::SeqCst);
    let sink_used = state.sink_used.load(Ordering::SeqCst);
    let mut block = format!(
        "composed failure: elapsed_ms={} stage={stage} handler invocations={invocations}\n",
        state.started.elapsed().as_millis()
    );
    let mut safe = Vec::<String>::new();
    let lines = state.trace.lock().unwrap_or_else(|p| p.into_inner());
    for line in lines.iter().rev() {
        let allowed = line.starts_with("shaar-client: direct attempts")
            || line.starts_with("shaar-client: record lookup")
            || line.starts_with("shaar-client: route path=");
        if allowed {
            safe.push(line.clone());
            if safe.len() == 64 {
                break;
            }
        }
    }
    drop(lines); // never hold the sink lock across the stderr write
    if !sink_used {
        block.push_str("composed failure: trace not retained\n");
    } else if safe.is_empty() {
        block.push_str("composed failure: sink invoked but no safe trace lines retained\n");
    } else {
        for line in safe.iter().rev() {
            block.push_str(&format!("composed failure: {line}\n"));
        }
    }
    eprint!("{block}");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = FailureState::new();
    let result = async {
        let server_identity = Identity::generate();
        let client_identity = Identity::generate();
        let server_key = PeerKey::of(&server_identity);
        let client_key = PeerKey::of(&client_identity);
        if server_key == client_key {
            return Err("the two fresh identities produced the same peer key".into());
        }
        let (server_responder, client_responder, server_transit, client_transit) = endpoints()?;
        println!(
            "KEYS {} {}",
            hex(server_key.as_bytes()),
            hex(client_key.as_bytes())
        );
        std::io::stdout().flush()?;

        // Handler oracle: one invocation, authenticated peer, exact request and EOF,
        // exact reply and half-close. Failures are retained, never a worker panic.
        // The ENTRY counter is bumped first in the handler CLOSURE (an unpolled
        // future still counts); completion is recorded in the retained result slot.
        let invocations = Arc::new(AsyncMutex::new(Vec::<Result<(), String>>::new()));
        let handler_entries = state.entries.clone();
        let handler_state = invocations.clone();
        let expected_client_key = client_key;
        let mut server = Server::builder(server_identity)
            .allow(AllowList::new([client_key])?)
            .handler(move |peer: PeerKey, mut stream: ServiceStream| {
                // Synchronous, first statement of the CLOSURE: counted even if
                // the returned future is never polled. `fetch_add` takes the
                // counter by shared reference, so the closure stays `Fn`.
                handler_entries.fetch_add(1, Ordering::SeqCst);
                let state = handler_state.clone();
                async move {
                    let outcome = serve(peer, expected_client_key, &mut stream).await;
                    // Bounded: two retained outcomes are enough to expose a repeat.
                    let mut retained = state.lock().await;
                    if retained.len() < 2 {
                        retained.push(outcome);
                    }
                }
            })
            .network(Network::Custom(NetworkSpec {
                bootstrap: vec![server_responder],
                ygg_peers: vec![server_transit],
                relay: None,
            }))
            .fallback(Fallback::Signal)
            .publish_address(PublishAddress::Off)
            .build()?
            .start()
            .await?;
        state.set_stage("servers started");

        // The Client side (including the GO wait) runs only after the Server is
        // up; on ANY failure the Server is still stopped and joined by the caller,
        // unless run_client already waited on it after the joined role stops.
        let mut server_waited = false;
        let outcome = run_client(
            &mut server,
            &invocations,
            &state.entries,
            &state,
            server_key,
            client_identity,
            client_responder.clone(),
            client_transit.clone(),
            &mut server_waited,
        )
        .await;
        // The Result is consumed exactly once: the Err arm performs the Server
        // cleanup (unless run_client already completed the joined waits) and
        // returns; only the Ok arm falls through to the APP_OK receipt.
        match outcome {
            Err(mut error) => {
                // Early failures (GO pipe, config/build, Client start) happen
                // before both roles ran: stop and join the Server here. Once
                // run_client completed the joined waits, the Server has already
                // ended — `wait()` is one-shot, and a second call would falsely
                // report a cleanup failure.
                if !server_waited {
                    server.request_stop();
                    if let Err(wait_error) = server.wait().await {
                        error = format!("{error}; Server cleanup wait also failed: {wait_error}")
                            .into();
                    }
                }
                return Err(error);
            }
            Ok(()) => {}
        }
        println!("{APP_OK}");
        Ok(())
    }
    .await;
    if result.is_err() {
        emit_failure(&state);
    }
    result
}

/// Client side of the case. The exact exchange, one observed successful
/// handler completion and the client traces are all verified BEFORE the roles
/// are stopped and `EXCHANGE_OK` is emitted; after the joined shutdown the
/// counts and result are re-checked so an invocation aborted during shutdown
/// cannot go uncounted. Both roles are stopped before either is waited on,
/// and both joined outcomes are inspected even when the exchange failed.
async fn run_client(
    server: &mut RunningServer,
    invocations: &AsyncMutex<Vec<Result<(), String>>>,
    entries: &AtomicUsize,
    state: &FailureState,
    server_key: PeerKey,
    client_identity: Identity,
    responder: String,
    transit: String,
    server_waited: &mut bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Retained command-pipe reader: GO is consumed from it, then an EOF
    // watcher keeps watching for the parent closing the pipe while post-GO
    // child work is still pending.
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    wait_for_go(&mut stdin_lines).await?;
    state.set_stage("GO received");
    let mut pipe_closed = tokio::spawn(watch_pipe_eof(stdin_lines));
    let client = build_client(
        client_identity,
        server_key,
        responder,
        transit,
        state.trace.clone(),
        state.sink_used.clone(),
    )?;
    state.set_stage("Client built");
    // `Client::start(self)` is cancel-unsafe, so the start future is pinned
    // ONCE and always polled to completion — never dropped, recreated or
    // timed out. Parent pipe EOF is only OBSERVED concurrently during
    // startup: the flag latches (the watcher branch is disabled afterwards,
    // so no duplicate polls) and the same start future keeps running; once
    // the RunningClient exists after an EOF, both roles are stopped before
    // either is awaited. A hung startup is bounded only by the parent's
    // grace/kill fallback.
    let mut parent_eof = false;
    let mut client = {
        let start_fut = client.start();
        tokio::pin!(start_fut);
        let mut eof_latched = false;
        let started = loop {
            tokio::select! {
                res = &mut start_fut => break res,
                _ = &mut pipe_closed, if !eof_latched => {
                    parent_eof = true;
                    eof_latched = true;
                }
            }
        };
        match started {
            Ok(client) => client,
            Err(error) => return Err(error.into()),
        }
    };
    if parent_eof {
        // Startup survived a parent EOF: stop BOTH roles before awaiting
        // either, join them, and report; main's Err arm skips its own Server
        // cleanup because `server_waited` is set.
        emit_failure(state); // before any stop: a stalled stop must not hide it
        client.request_stop();
        server.request_stop();
        let (client_outcome, server_outcome) = tokio::join!(client.wait(), server.wait());
        *server_waited = true;
        let mut failures = vec!["parent closed the command pipe during Client startup".to_owned()];
        for (role, outcome) in [("Client", client_outcome), ("Server", server_outcome)] {
            if let Err(error) = outcome {
                failures.push(format!("{role} role failed: {error}"));
            }
        }
        return Err(failures.join("; ").into());
    }

    // One application stream: exact request, half-close, exact reply, EOF.
    // The result is retained and checked before stop (gating EXCHANGE_OK);
    // final failures are still aggregated after the joined stop.
    // The exchange is raced against the parent pipe EOF: if the parent closes
    // the pipe mid-exchange, the pending `connect_with_path` future is
    // dropped. This is SAFE here: `RunningClient::connect_with_path(&self) ->
    // Result<OpenedStream, SdkError>` is documented `cancel-safe: NO` —
    // dropping it only abandons the caller's result (the Server may still
    // observe the open), it holds no exclusive handle, and this child
    // never retries the exchange afterwards; it stops both roles via the
    // cancellation-safe `request_stop`/`wait` pair and joins them instead.
    // The returned `StreamPath` is captured and asserted: with `Fallback::Signal`
    // (see `build_client`) the payload path can only be native.
    let mut parent_eof = false;
    let mut path: Option<StreamPath> = None;
    let exchange = {
        let mut exchange_fut = std::pin::pin!(async {
            let mut opened = client.connect_with_path().await?;
            path = Some(opened.path());
            state.set_stage("stream opened");
            let stream = opened.stream_mut();
            stream.write_all(REQUEST).await?;
            stream.shutdown().await?;
            let mut reply = vec![0; REPLY.len()];
            stream.read_exact(&mut reply).await?;
            if reply != REPLY {
                return Err(std::io::Error::other("composed handler reply bytes differ").into());
            }
            let mut extra = [0; 1];
            if stream.read(&mut extra).await? != 0 {
                return Err(std::io::Error::other("trailing byte after the handler reply").into());
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        });
        tokio::select! {
            result = &mut exchange_fut => result,
            _ = &mut pipe_closed => {
                parent_eof = true;
                Ok::<(), Box<dyn std::error::Error>>(())
            }
        }
    };
    let exchange = if parent_eof {
        Err("parent closed the command pipe before the exchange finished".into())
    } else {
        exchange
    };
    if exchange.is_ok() && !parent_eof {
        state.set_stage("exchange done");
    }

    // Wait for and verify the successful handler completion BEFORE requesting
    // any stop. The entry counter alone is not proof: the retained result must
    // be observed too. This wait is ALSO raced against the parent pipe EOF so
    // a pending bounded wait cannot outlive a dead command pipe. The
    // `AsyncMutex` guard is only ever held inside the raced future and drops
    // with it; `lock().await` is itself cancellation-safe. The EXCHANGE_OK
    // marker is only emitted once this, the exchange and the trace checks
    // have all succeeded. Pre-stop failures are RETAINED, never returned
    // early: the roles are still stopped and joined below so both cleanup
    // outcomes are always inspected.
    let mut pre_stop = Vec::<String>::new();
    let handler_seen = AtomicBool::new(false);
    if !parent_eof {
        let handler_result = {
            let mut settle_fut = std::pin::pin!(async {
                loop {
                    if entries.load(Ordering::SeqCst) >= 1 {
                        let outcomes = invocations.lock().await;
                        if let Some(outcome) = outcomes.last() {
                            // The product reports the answer before it emits the
                            // trace line: settle only when both hold.
                            handler_seen.store(true, Ordering::SeqCst);
                            if outcome.is_err() || verify_traces(&state.trace).is_ok() {
                                break outcome.clone();
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            tokio::select! {
                result = &mut settle_fut => Ok(result),
                _ = &mut pipe_closed => {
                    parent_eof = true;
                    Err(None)
                }
                _ = timeout(HANDLER_SETTLE, std::future::pending::<()>()) => Err(Some(())),
            }
        };
        match handler_result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => pre_stop.push(format!("handler outcome failed: {error}")),
            Err(None) => pre_stop
                .push("parent closed the command pipe before the handler settled".to_owned()),
            Err(Some(())) if handler_seen.load(Ordering::SeqCst) => pre_stop
                .push("Client trace lines did not arrive before the settle deadline".to_owned()),
            Err(Some(())) => pre_stop
                .push("handler did not complete before the EXCHANGE_OK settle deadline".to_owned()),
        }
    }
    let entry_count = entries.load(Ordering::SeqCst);
    if entry_count != 1 {
        pre_stop.push(format!(
            "handler ran {entry_count} times, expected exactly one entry"
        ));
    }
    // A failed exchange (bad reply bytes, trailing byte, EOF race) is also a
    // RETAINED pre-stop failure: the marker must only print after the exact
    // exchange succeeded, even if the handler and trace checks passed. The
    // error is borrowed (`as_ref`) so the owned result is still aggregated
    // after the joined shutdown below.
    if !parent_eof {
        if let Err(error) = exchange.as_ref() {
            pre_stop.push(format!("exact exchange failed before EXCHANGE_OK: {error}"));
        }
    }
    if let Err(error) = verify_traces(&state.trace) {
        pre_stop.push(format!("client traces: {error}"));
    }
    // Exact, code-backed path assertion: this fixture's Client pins
    // `Fallback::Signal`, which starts no Yggdrasil payload path, so the only
    // successful tracked open can report `StreamPath::Native`.
    match path {
        Some(StreamPath::Native) => {}
        Some(other) => pre_stop.push(format!(
            "tracked open path is {}, expected native",
            other.as_str()
        )),
        None => pre_stop.push("the tracked open completed without a path".to_owned()),
    }
    if parent_eof {
        // The parent is gone: stop ALL started roles BEFORE awaiting either,
        // then join both and report. The EOF watcher has already resolved.
        emit_failure(state); // before any stop: a stalled stop must not hide it
        client.request_stop();
        server.request_stop();
        let (client_outcome, server_outcome) = tokio::join!(client.wait(), server.wait());
        *server_waited = true;
        let mut failures =
            vec!["parent closed the command pipe during the child's post-GO work".to_owned()];
        for (role, outcome) in [("Client", client_outcome), ("Server", server_outcome)] {
            if let Err(error) = outcome {
                failures.push(format!("{role} role failed: {error}"));
            }
        }
        failures.extend(pre_stop);
        // The EOF watcher already resolved (it won the race above); the
        // completed JoinHandle is simply dropped here — a JoinHandle must
        // never be awaited twice.
        return Err(failures.join("; ").into());
    }
    // Normal path: parent_eof is false and pre_stop is settled, so disable
    // the EOF watcher BEFORE the marker is emitted — the parent closes stdin
    // as soon as it sees the flushed marker, and the watcher must not win
    // that race and falsely trigger parent-EOF cleanup. After this abort,
    // no duplicate stop/wait can be triggered by EOF.
    pipe_closed.abort();
    if pre_stop.is_empty() {
        println!(
            "SDK_CONSUMER_COMPOSED_PATH={}",
            // pre_stop is empty only when the path was verified native.
            path.expect("verified path").as_str()
        );
        std::io::stdout().flush()?;
        println!("{EXCHANGE_OK}");
        std::io::stdout().flush()?;
    }

    // Stop before waiting; inspect all outcomes no matter what failed.
    client.request_stop();
    server.request_stop();
    let (client_outcome, server_outcome) = tokio::join!(client.wait(), server.wait());
    // The Server has now been waited on once; `wait()` is one-shot, so the
    // caller must not stop/wait again on the error path below.
    *server_waited = true;
    let mut failures = Vec::<String>::new();
    for (role, outcome) in [("Client", client_outcome), ("Server", server_outcome)] {
        if let Err(error) = outcome {
            failures.push(format!("{role} role failed: {error}"));
        }
    }
    if let Err(error) = exchange {
        failures.push(format!("exact exchange failed: {error}"));
    }
    failures.extend(pre_stop);
    if !failures.is_empty() {
        return Err(failures.join("; ").into());
    }

    // Both roles have fully ended, so re-check the counts and the retained
    // result: an invocation aborted during shutdown cannot go uncounted, and
    // the traces are re-verified against the final sink contents.
    let entry_count = entries.load(Ordering::SeqCst);
    if entry_count != 1 {
        return Err(format!("handler ran {entry_count} times, expected exactly one entry").into());
    }
    let outcomes = invocations.lock().await.clone();
    if outcomes.len() != 1 {
        return Err(format!(
            "handler retained {} outcomes, expected exactly one",
            outcomes.len()
        )
        .into());
    }
    outcomes.into_iter().next().unwrap()?;
    verify_traces(&state.trace)?;
    Ok(())
}

/// Builds the key-only composed Client and checks its configuration before
/// start: pinned Server key, no server address hint, Signal fallback, exactly
/// its own numeric responder and transit URI, empty bootstrap hostnames, a
/// present signaling section without a relay.
fn build_client(
    identity: Identity,
    server_key: PeerKey,
    responder: String,
    transit: String,
    lines: Arc<Mutex<Vec<String>>>,
    sink_used: Arc<AtomicBool>,
) -> Result<Client, Box<dyn std::error::Error>> {
    // The sink owns cloned Arcs ('static). Bounded by TRACE_CAP (lines dropped
    // when full). The lock WAITS (poison recovered): `try_lock` dropped required
    // lines under contention. The guard spans only the capacity check and push.
    let sink_lines = lines;
    let client = Client::builder(identity, server_key)
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![responder.clone()],
            ygg_peers: vec![transit.clone()],
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .log_sink(move |line: &str| {
            sink_used.store(true, Ordering::SeqCst);
            let mut end = 240_usize.min(line.len());
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            let retained = line[..end].to_owned();
            let mut lines = sink_lines.lock().unwrap_or_else(|p| p.into_inner());
            if lines.len() < TRACE_CAP {
                lines.push(retained); // drop the line when full
            }
        })
        .build()?;
    if client.server() != server_key {
        return Err("Client handle does not pin the expected Server key".into());
    }
    let config = client.config();
    if config.server_address().is_some() {
        return Err("key-only composed Client carries a server address hint".into());
    }
    if config.fallback() != Fallback::Signal {
        return Err("Client fallback is not Signal".into());
    }
    let network = config
        .network()
        .ok_or("composed Client config lacks the network object")?;
    let mainline = network
        .mainline()
        .ok_or("composed Client config lacks the Mainline section")?;
    if mainline.hosts() != &[] {
        return Err("composed Client bootstrap carries hostname entries".into());
    }
    let expected = responder
        .rsplit_once(':')
        .and_then(|(ip, port)| Some((ip.parse::<std::net::Ipv4Addr>().ok()?, port.parse().ok()?)))
        .ok_or("fixture responder endpoint is not numeric ip:port")?;
    if mainline.bootstrap() != &[std::net::SocketAddrV4::new(expected.0, expected.1)] {
        return Err("composed Client bootstrap is not exactly its own responder".into());
    }
    let ygg = network
        .ygg()
        .ok_or("composed Client config lacks the Yggdrasil section")?;
    if ygg.peers().len() != 1 || ygg.peers()[0] != transit {
        return Err("composed Client Ygg peers are not exactly its own transit".into());
    }
    let signaling = network
        .signaling()
        .ok_or("composed Client config lacks the signaling section")?;
    if signaling.relay().is_some() {
        return Err("composed Client carries a relay".into());
    }
    Ok(client)
}

/// One authenticated handler request/reply; `Err` names the violated oracle.
async fn serve(peer: PeerKey, expected: PeerKey, stream: &mut ServiceStream) -> Result<(), String> {
    if peer != expected {
        return Err("handler saw a peer other than the authorized client key".to_owned());
    }
    let mut request = Vec::new();
    stream
        .read_to_end(&mut request)
        .await
        .map_err(|error| format!("handler request read failed: {error}"))?;
    if request != REQUEST {
        return Err("handler request bytes differ from the oracle request".to_owned());
    }
    stream
        .write_all(REPLY)
        .await
        .map_err(|error| format!("handler reply write failed: {error}"))?;
    stream
        .shutdown()
        .await
        .map_err(|error| format!("handler half-close failed: {error}"))?;
    Ok(())
}

/// Corroboration only: the Client instance's own direct-attempt line must report
/// a connected candidate, and its route line a positive record count with zero
/// configured hints. Elapsed milliseconds are never compared.
fn verify_traces(lines: &Mutex<Vec<String>>) -> Result<(), Box<dyn std::error::Error>> {
    let lines = lines.lock().unwrap_or_else(|p| p.into_inner());
    let connected = lines.iter().any(|line| {
        line.starts_with("shaar-client: direct attempts") && line.contains("connected=yes")
    });
    if !connected {
        return Err("client trace lacks a connected=yes direct-attempt line".into());
    }
    let found = lines.iter().any(|line| {
        line.starts_with("shaar-client: record lookup outcome=found") && !line.contains("record=0")
    });
    if !found {
        return Err("client trace lacks a found service-key record lookup".into());
    }
    let routed = lines.iter().any(|line| {
        line.starts_with("shaar-client: route path=")
            // A Yggdrasil fallback route would not prove discovery.
            && line.contains("path=native")
            && line.contains("hint:0")
            && line.rsplit("candidates=record:").next().is_some_and(|rest| {
                rest.split(',')
                    .next()
                    .and_then(|count| count.parse::<usize>().ok())
                    .is_some_and(|count| count > 0)
            })
    });
    if !routed {
        return Err("client trace lacks a native route with a positive record count".into());
    }
    Ok(())
}

/// The four numeric fixture endpoints from argv: Server responder, Client
/// responder, Server transit URI, Client transit URI. No defaults: a missing
/// or malformed endpoint fails closed.
fn endpoints() -> Result<(String, String, String, String), Box<dyn std::error::Error>> {
    let values: Vec<String> = std::env::args().skip(1).collect();
    if values.len() != 4 {
        return Err(format!(
            "expected exactly four fixture endpoints on argv, found {}",
            values.len()
        )
        .into());
    }
    let (server_responder, client_responder, server_transit, client_transit) = (
        values[0].clone(),
        values[1].clone(),
        values[2].clone(),
        values[3].clone(),
    );
    for responder in [&server_responder, &client_responder] {
        if responder.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("fixture responder is not a numeric endpoint: {responder}").into());
        }
    }
    for transit in [&server_transit, &client_transit] {
        if !transit.starts_with("tcp://127.0.0.1:") {
            return Err(format!("fixture transit is not a numeric tcp:// URI: {transit}").into());
        }
    }
    Ok((
        server_responder,
        client_responder,
        server_transit,
        client_transit,
    ))
}

/// Reads lines from the retained command pipe until the parent's single `GO`
/// command.
async fn wait_for_go(
    lines: &mut tokio::io::Lines<BufReader<tokio::io::Stdin>>,
) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        let line = lines
            .next_line()
            .await?
            .ok_or("parent closed the command pipe before GO")?;
        if line.trim() == "GO" {
            return Ok(());
        }
    }
}

/// Retained EOF watcher over the command pipe after GO: consumes any further
/// lines and resolves when the parent closes the pipe (EOF) or the pipe
/// errors. Post-GO work selects against this so a dead parent cannot leave
/// the child's exchange or settle wait pending forever.
async fn watch_pipe_eof(mut lines: tokio::io::Lines<BufReader<tokio::io::Stdin>>) {
    loop {
        match lines.next_line().await {
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
