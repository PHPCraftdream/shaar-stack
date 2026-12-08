#![forbid(unsafe_code)]
//! RELAY-1B-A Stage A relay measurement diagnostic.
//!
//! Fail-closed by construction: unknown, missing or changed arguments produce
//! a typed error and no socket is ever created. Public mode performs exactly
//! one UDP DNS A query, pins the admitted answer numerically, and calls
//! `collect_referrals` once. Loopback mode (`dns-only-loopback-fixture`) is a
//! DNS-only loopback fixture: it performs only the bounded DNS exchange
//! against a loopback resolver and never creates a carrier, never dials and
//! never runs collection; CI integration tests drive the full collection
//! path separately through `CarrierHandle::collect_referrals`. No environment
//! variables, retries, TCP fallback or raw packet/key/peer-text output.

mod budget;

use budget::{Budget, BudgetFail, DNS_WINDOW, TXID, WIRE_CEILING, WireFail, wire};
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use shaar_p2p::{Carrier, CarrierHandle, DiscoveryConfig};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// The one approved Stage A bootstrap name.
const APPROVED_NAME: &str = "am6.bootstrap.libp2p.io.";
/// The one approved public resolver endpoint.
const APPROVED_RESOLVER: &str = "1.1.1.1:53";
/// The one approved seed peer identity.
const APPROVED_SEED_PEER: &str = "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb";
/// The one approved seed TCP port.
const APPROVED_SEED_PORT: u16 = 4001;
/// Discovery window for the single collection operation.
const DISCOVERY_WINDOW: Duration = Duration::from_secs(10);

/// Typed fail-closed stage failure; rendered as a fixed ASCII token only.
#[derive(Debug)]
#[allow(dead_code)] // the typed detail is for Debug in tests; the receipt prints only the reason token
enum StageFail {
    Usage(&'static str),
    Budget(BudgetFail),
    Dns(WireFail),
    Validation(&'static str),
    Io(&'static str),
    DiscoveryWindow,
}

impl StageFail {
    /// Stable machine-readable stop reason for the receipt line.
    fn reason(&self) -> &'static str {
        match self {
            Self::Usage(_) => "usage",
            Self::Budget(_) => "budget",
            Self::Dns(_) => "dns",
            Self::Validation(_) => "validation",
            Self::Io(_) => "io",
            Self::DiscoveryWindow => "discovery-window",
        }
    }
}

impl fmt::Display for StageFail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl From<BudgetFail> for StageFail {
    fn from(fail: BudgetFail) -> Self {
        Self::Budget(fail)
    }
}

impl From<WireFail> for StageFail {
    fn from(fail: WireFail) -> Self {
        Self::Dns(fail)
    }
}

/// Explicit CLI inputs; every field is required and table-checked.
#[derive(Debug, Clone, Copy)]
struct Args {
    public: bool,
    resolver: SocketAddr,
    seed_peer: PeerId,
    seed_port: u16,
}

fn expect_table(value: &str, expected: &str) -> Result<(), StageFail> {
    if value != expected {
        return Err(StageFail::Usage("flag value differs from the stage table"));
    }
    Ok(())
}

/// Strict parser: exact flag set, exact table values, no environment fallback.
/// Every flag, including each required one, is rejected if it appears twice.
fn once<T: Copy>(slot: &mut Option<T>, value: Result<T, StageFail>) -> Result<T, StageFail> {
    if slot.is_some() {
        return Err(StageFail::Usage("duplicate flag"));
    }
    let parsed = value?;
    *slot = Some(parsed);
    Ok(parsed)
}

fn parse_args<I: Iterator<Item = String>>(mut args: I) -> Result<Args, StageFail> {
    let mut stage = None;
    let mut mode = None;
    let mut resolver = None;
    let mut name = None;
    let mut seed_peer = None;
    let mut seed_port = None;
    let mut timeout = None;
    let mut window = None;
    let mut deadline = None;
    let mut packets = None;
    let mut bytes = None;
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or(StageFail::Usage("flag without a value"))?;
        match flag.as_str() {
            "--stage" => once(&mut stage, expect_table(&value, "a"))?,
            "--mode" => {
                once(
                    &mut mode,
                    match value.as_str() {
                        "public" => Ok(true),
                        "loopback" => Ok(false),
                        _ => Err(StageFail::Usage("mode must be public or loopback")),
                    },
                )?;
            }
            "--resolver" => {
                once(
                    &mut resolver,
                    SocketAddr::from_str(&value)
                        .map_err(|_| StageFail::Usage("resolver is not a socket address")),
                )?;
            }
            "--name" => once(&mut name, expect_table(&value, APPROVED_NAME))?,
            "--seed-peer" => {
                once(
                    &mut seed_peer,
                    PeerId::from_str(&value)
                        .map_err(|_| StageFail::Usage("seed peer is not a peer identity")),
                )?;
            }
            "--seed-port" => {
                once(
                    &mut seed_port,
                    value
                        .parse::<u16>()
                        .map_err(|_| StageFail::Usage("seed port is not a port number")),
                )?;
                expect_table(&value, "4001")?;
            }
            "--dns-timeout-secs" => once(&mut timeout, expect_table(&value, "2"))?,
            "--discovery-window-secs" => once(&mut window, expect_table(&value, "10"))?,
            "--stage-deadline-secs" => once(&mut deadline, expect_table(&value, "120"))?,
            "--max-packets" => once(&mut packets, expect_table(&value, "256"))?,
            "--max-bytes" => once(&mut bytes, expect_table(&value, "65536"))?,
            _ => return Err(StageFail::Usage("unknown flag")),
        }
    }
    if timeout.is_none() {
        return Err(StageFail::Usage("missing --dns-timeout-secs"));
    }
    if window.is_none() {
        return Err(StageFail::Usage("missing --discovery-window-secs"));
    }
    if deadline.is_none() {
        return Err(StageFail::Usage("missing --stage-deadline-secs"));
    }
    if packets.is_none() {
        return Err(StageFail::Usage("missing --max-packets"));
    }
    if bytes.is_none() {
        return Err(StageFail::Usage("missing --max-bytes"));
    }
    let Some(public) = mode else {
        return Err(StageFail::Usage("missing --mode"));
    };
    stage.ok_or(StageFail::Usage("missing --stage"))?;
    let resolver = resolver.ok_or(StageFail::Usage("missing --resolver"))?;
    name.ok_or(StageFail::Usage("missing --name"))?;
    let seed_peer = seed_peer.ok_or(StageFail::Usage("missing --seed-peer"))?;
    let seed_port = seed_port.ok_or(StageFail::Usage("missing --seed-port"))?;
    if resolver.port() == 0 {
        return Err(StageFail::Usage("resolver port must be nonzero"));
    }
    if public {
        if resolver != SocketAddr::from_str(APPROVED_RESOLVER).expect("constant parses") {
            return Err(StageFail::Usage("public resolver differs from the table"));
        }
        if seed_peer.to_string() != APPROVED_SEED_PEER {
            return Err(StageFail::Usage("public seed peer differs from the table"));
        }
        if seed_port != APPROVED_SEED_PORT {
            return Err(StageFail::Usage("public seed port differs from the table"));
        }
    } else if resolver.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(StageFail::Usage(
            "loopback resolver must be exactly 127.0.0.1",
        ));
    }
    Ok(Args {
        public,
        resolver,
        seed_peer,
        seed_port,
    })
}

/// One bounded UDP DNS exchange: charge deadline before the bind, before the
/// send and before the receive-admission boundary, admit receive only after a
/// bounded read from the exact configured resolver source, absolute DNS
/// deadline computed once before the bind and capped by the remaining stage
/// time and never reset, one question, at most one A answer. The outbound DNS
/// socket binds 0.0.0.0:0 in explicit public mode (an ephemeral source for
/// one outbound query to the approved resolver, never a listening public
/// endpoint) and 127.0.0.1:0 for loopback.
async fn measure_dns(
    resolver: SocketAddr,
    public: bool,
    budget: &mut Budget,
) -> Result<Ipv4Addr, StageFail> {
    let query = wire::encode_question(TXID, APPROVED_NAME)?;
    // The absolute DNS deadline is fixed once here; bind, send and receive are
    // each wrapped in timeout(min(dns remaining, budget remaining)) and never
    // reset.
    let dns_deadline = Instant::now() + DNS_WINDOW;
    let bind = if public {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    };
    budget.charge_deadline()?;
    let dns_left = dns_deadline
        .saturating_duration_since(Instant::now())
        .min(budget.remaining());
    let socket = tokio::time::timeout(dns_left, UdpSocket::bind(bind))
        .await
        .map_err(|_| StageFail::Dns(WireFail::Timeout))?
        .map_err(|_| StageFail::Io("dns socket bind failed"))?;
    budget.charge_deadline()?;
    budget.charge_send(query.len())?;
    let dns_left = dns_deadline
        .saturating_duration_since(Instant::now())
        .min(budget.remaining());
    let sent = tokio::time::timeout(dns_left, socket.send_to(&query, resolver))
        .await
        .map_err(|_| StageFail::Dns(WireFail::Timeout))?
        .map_err(|_| StageFail::Io("dns send failed"))?;
    budget.observe_sent(sent);
    let mut buffer = [0u8; 513];
    budget.charge_deadline()?;
    let dns_left = dns_deadline
        .saturating_duration_since(Instant::now())
        .min(budget.remaining());
    let (length, source) = tokio::time::timeout(dns_left, socket.recv_from(&mut buffer))
        .await
        .map_err(|_| StageFail::Dns(WireFail::Timeout))?
        .map_err(|_| StageFail::Io("dns receive failed"))?;
    // Zero-trust source binding: answers from any other endpoint are refused
    // before admission, parsing or any budget charge.
    if source != resolver {
        return Err(StageFail::Dns(WireFail::Header));
    }
    if length > WIRE_CEILING {
        return Err(StageFail::Dns(WireFail::Overflow));
    }
    budget.charge_recv(length)?;
    let address = wire::parse_a_response(&buffer[..length], TXID, APPROVED_NAME)?;
    budget.observe_received(length);
    Ok(address)
}

/// Strict, public-visibility validation of the admitted answer: only the
/// canonical public `/ip4/.../tcp/4001/p2p/<seed>` tuple for the approved
/// seed survives `DiscoveryConfig::new`'s own seed grammar and scope rules.
fn pin_answer(
    answer: Ipv4Addr,
    resolver: SocketAddr,
    seed_peer: PeerId,
    seed_port: u16,
) -> Result<DiscoveryConfig, StageFail> {
    let mut address = Multiaddr::empty();
    address.push(libp2p::multiaddr::Protocol::Ip4(answer));
    address.push(libp2p::multiaddr::Protocol::Tcp(seed_port));
    address.push(libp2p::multiaddr::Protocol::P2p(seed_peer));
    DiscoveryConfig::new(vec![(seed_peer, address)], vec![resolver])
        .map_err(|_| StageFail::Validation("admitted answer failed strict seed validation"))
}

/// Canonical public serialization of a typed referral tuple: a Multiaddr
/// built only from `PeerId`/`SocketAddr` values, never raw wire or peer text.
fn canonical_referral(peer: PeerId, address: SocketAddr) -> String {
    let mut multi = Multiaddr::empty();
    match address {
        SocketAddr::V4(ip) => multi.push(Protocol::Ip4(*ip.ip())),
        SocketAddr::V6(ip) => multi.push(Protocol::Ip6(*ip.ip())),
    }
    multi.push(Protocol::Tcp(address.port()));
    multi.push(Protocol::P2p(peer));
    multi.to_string()
}

/// Bounded typed receipt line; only counters, never raw wire or key text.
/// Referral tuples are printed only between the explicit markers and at most
/// two typed values.
fn print_receipt(mode: &str, stop: &str, referrals: &[(PeerId, SocketAddr)], budget: &Budget) {
    println!(
        "stage=a mode={mode} stop={stop} referrals-admitted={}",
        referrals.len()
    );
    println!("budget {}", budget.receipt());
    // Referral scheduling is always denied: collection never dials a referred
    // peer, and this process performs no further dial after the one collection.
    println!("referral-scheduling denied");
    println!("private-referral-block enforced");
    // Internal TCP/Noise/Kademlia writes are not interceptable through the
    // public carrier API; the budget claims only its explicit charges. The
    // dial/FIND_NODE charges are logical only: they never count as wire
    // packets or bytes.
    println!("wire-accounting admitted-only");
    println!("dial-find-node-charges logical-only");
    println!("PRIVATE_REFERRALS_BEGIN");
    for (peer, address) in referrals.iter().take(2) {
        println!("referral {}", canonical_referral(*peer, *address));
    }
    println!("PRIVATE_REFERRALS_END");
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut budget = Budget::new(Instant::now());
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(fail) => {
            eprintln!("stage-a-fail reason={}", fail.reason());
            return ExitCode::from(2);
        }
    };
    let mode = if args.public {
        "public"
    } else {
        "dns-only-loopback-fixture"
    };
    let answer = match measure_dns(args.resolver, args.public, &mut budget).await {
        Ok(answer) => answer,
        Err(fail) => return fail_exit(fail, mode, &[], &budget),
    };
    if !args.public {
        // Loopback mode: the bounded exchange is the whole measurement. The
        // answer is never dialed and never printed; no carrier is created and
        // no collection is run here (CI integration tests drive the full
        // collection path separately).
        print_receipt(mode, "completed", &[], &budget);
        return ExitCode::SUCCESS;
    }
    let config = match pin_answer(answer, args.resolver, args.seed_peer, args.seed_port) {
        Ok(config) => config,
        Err(fail) => return fail_exit(fail, mode, &[], &budget),
    };
    let key = Keypair::generate_ed25519();
    // Loopback-only carrier listener for every mode; never a public listener
    // and never advertised. The target resolver may be public; the seed dial
    // uses the numeric pinned address.
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    // Charge the wall-clock budget immediately before the carrier bind: bind
    // creates the loopback listener synchronously and cannot be wrapped in an
    // async timeout, so the pre-bind admission boundary is the enforcement
    // point.
    if let Err(fail) = budget.charge_deadline() {
        return fail_exit(StageFail::Budget(fail), mode, &[], &budget);
    }
    let (carrier, handle, _incoming) =
        match Carrier::bind_with_discovery(key, bind, Vec::new(), config) {
            Ok(bound) => bound,
            Err(_) => return fail_exit(StageFail::Io("carrier bind failed"), mode, &[], &budget),
        };
    // Explicit oneshot stop signal; the task is awaited on success and on
    // every failure path so no detached worker survives.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    // Retained as a mutable handle: timeout borrows it so expiration never
    // silently detaches the carrier task.
    let mut runner = tokio::spawn(carrier.run(async move {
        let _ = stop_rx.await;
    }));
    let referrals = run_collection(&handle, &mut budget).await;
    let referrals = match referrals {
        Ok(referrals) => referrals,
        Err(fail) => {
            return close_carrier(fail, mode, handle, stop_tx, runner, &mut budget).await;
        }
    };
    drop(handle);
    let _ = stop_tx.send(());
    let joined = tokio::time::timeout(budget.remaining(), &mut runner).await;
    match joined {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(_))) => {
            return fail_exit(
                StageFail::Io("carrier close exceeded the stage deadline"),
                mode,
                &[],
                &budget,
            );
        }
        Err(_) => {
            // The deadline expired with the carrier task still running: abort
            // it and await destruction before returning. Cleanup may complete
            // only after the 120s deadline on this timeout path.
            runner.abort();
            let _ = runner.await;
            return fail_exit(
                StageFail::Io("carrier close exceeded the stage deadline"),
                mode,
                &[],
                &budget,
            );
        }
        Ok(Err(_)) => {
            return fail_exit(StageFail::Io("carrier task panicked"), mode, &[], &budget);
        }
    }
    print_receipt("public", "completed", &referrals, &budget);
    ExitCode::SUCCESS
}

/// Signals stop and awaits the carrier task within the remaining absolute
/// stage deadline (never reset), on every failure path.
fn close_carrier<'a>(
    fail: StageFail,
    mode: &'a str,
    handle: CarrierHandle,
    stop_tx: tokio::sync::oneshot::Sender<()>,
    mut runner: tokio::task::JoinHandle<std::io::Result<()>>,
    budget: &'a mut Budget,
) -> impl Future<Output = ExitCode> + 'a {
    drop(handle);
    let _ = stop_tx.send(());
    let remaining = budget.remaining();
    async move {
        let joined = tokio::time::timeout(remaining, &mut runner).await;
        if !matches!(joined, Ok(Ok(Ok(())))) {
            if joined.is_err() {
                // Deadline expired with the carrier task still running: abort
                // and join destruction before returning. Cleanup may finish
                // only after the 120s deadline on this timeout path.
                runner.abort();
                let _ = runner.await;
            }
            eprintln!(
                "stage-a-fail reason=carrier-close-undetermined cleanup-may-exceed-deadline=true"
            );
            return ExitCode::from(2);
        }
        fail_exit(fail, mode, &[], budget)
    }
}

/// Pre-charges the logical dial-attempt and FIND_NODE, then performs the one
/// bounded collection through the carrier's own single dial/query path.
/// Returns the bounded typed referral tuples, capped at two.
async fn run_collection(
    handle: &CarrierHandle,
    budget: &mut Budget,
) -> Result<Vec<(PeerId, SocketAddr)>, StageFail> {
    budget.charge_deadline()?;
    budget.charge_dial()?;
    budget.charge_find_node()?;
    let wait = budget.remaining().min(DISCOVERY_WINDOW);
    let mut referrals = tokio::time::timeout(wait, handle.collect_referrals())
        .await
        .map_err(|_| StageFail::DiscoveryWindow)?
        .map_err(|_| StageFail::Io("collection failed"))?;
    referrals.truncate(2);
    Ok(referrals)
}

fn fail_exit(
    fail: StageFail,
    mode: &str,
    referrals: &[(PeerId, SocketAddr)],
    budget: &Budget,
) -> ExitCode {
    if !matches!(fail, StageFail::Usage(_)) {
        print_receipt(mode, fail.reason(), referrals, budget);
    }
    eprintln!("stage-a-fail reason={}", fail.reason());
    ExitCode::from(2)
}
