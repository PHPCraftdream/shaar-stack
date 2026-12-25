//! How long the NAT in front of this machine keeps a UDP mapping that carries no traffic: one
//! fresh socket per measurement pings a Mainline bootstrap host, stays silent, and pings the same
//! host from the same socket again. A different external endpoint means the mapping had expired.
//! The same endpoint means the mapping lived, or the NAT handed out the same port again; where
//! that port equals the local one (a port-preserving NAT, or none) the two cannot be told apart.
//! Only replies to these pings are seen: a packet of another peer is not tested. Not part of any
//! product path.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use super::super::nat_ports::{bootstrap_hosts, external_endpoint, ping_packet, random_id};
use crate::config::MainlineNetwork;
use crate::network::ports::recv_past_reset;

/// Silence times in seconds when the operator names none.
pub const DEFAULT_SILENCES: [u16; 8] = [10, 15, 20, 25, 30, 45, 60, 90];
/// Longest silence one run may wait.
pub const MAX_SILENCE_SECONDS: u16 = 100;
/// Most silence times of one run.
pub const MAX_SILENCES: usize = 8;
/// Sockets per silence time, so that one lost packet does not decide (at most 24 in a run).
const SOCKETS: usize = 3;
/// Most sends of one ping.
const TRIES: u8 = 3;
const TRY_WAIT: Duration = Duration::from_secs(1);
/// Bound for resolving the host names. With both pings and the longest silence a run stays
/// within 110 s.
const RESOLVE_LIMIT: Duration = Duration::from_secs(3);
const MAX_PACKET: usize = 1500;

/// The socket of one measurement; the seam for a fake NAT under paused time.
pub(crate) trait Link: Send + Sync + 'static {
    /// Sends one datagram; a failed send only leaves the ping unanswered.
    fn post(&self, packet: &[u8], to: SocketAddrV4) -> impl Future<Output = ()> + Send;
    fn fetch(
        &self,
        buffer: &mut [u8],
    ) -> impl Future<Output = io::Result<(usize, SocketAddr)>> + Send;
}

impl Link for UdpSocket {
    async fn post(&self, packet: &[u8], to: SocketAddrV4) {
        let _ = self.send_to(packet, to).await;
    }

    async fn fetch(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        recv_past_reset(self, buffer).await
    }
}

/// What one socket learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    /// The first ping got no answer, so nothing was measured.
    Unanswered,
    /// The second ping got no answer: not proof of an expired mapping.
    Lost,
    Kept,
    Changed,
    /// The same endpoint with the local port: expiry would look the same.
    Preserved,
}

/// The report of one socket: the index of its silence time, the outcome and the external address.
type Report = (usize, Seen, Option<Ipv4Addr>);

/// Measures how long an idle UDP mapping lives, for each of `silences` (seconds) at once, against
/// the bootstrap hosts of `network`, and returns the lines to print.
pub async fn nat_lifetime(
    network: &MainlineNetwork,
    silences: &[u16],
    show_address: bool,
) -> Result<Vec<String>, String> {
    let silences = ordered(silences)?;
    let hosts = timeout(RESOLVE_LIMIT, bootstrap_hosts(network))
        .await
        .unwrap_or_default();
    let mut links = Vec::with_capacity(silences.len() * SOCKETS);
    for _ in 0..silences.len() * SOCKETS {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .map_err(|error| format!("could not open a UDP socket: {error}"))?;
        let local = socket
            .local_addr()
            .map_err(|error| format!("could not read a socket port: {error}"))?
            .port();
        links.push((socket, local));
    }
    measure(links, hosts, &silences, TRY_WAIT, show_address).await
}

/// The silence times, checked, in ascending order and without repeats.
fn ordered(silences: &[u16]) -> Result<Vec<u16>, String> {
    if silences.is_empty() || silences.len() > MAX_SILENCES {
        return Err(format!("silence takes 1 to {MAX_SILENCES} values"));
    }
    if silences
        .iter()
        .any(|seconds| !(1..=MAX_SILENCE_SECONDS).contains(seconds))
    {
        return Err(format!(
            "a silence is 1 to {MAX_SILENCE_SECONDS} seconds long"
        ));
    }
    let mut ordered = silences.to_vec();
    ordered.sort_unstable();
    ordered.dedup();
    Ok(ordered)
}

/// Runs every socket of `links` at once: socket `i` belongs to silence `i / SOCKETS`. The tasks
/// are owned by this future and end with it.
async fn measure<L: Link>(
    links: Vec<(L, u16)>,
    hosts: Vec<SocketAddrV4>,
    silences: &[u16],
    try_wait: Duration,
    show_address: bool,
) -> Result<Vec<String>, String> {
    if hosts.is_empty() {
        return Err(
            "no DHT bootstrap hosts are available (see `config network public`)".to_owned(),
        );
    }
    let hosts: Arc<[SocketAddrV4]> = hosts.into();
    let mut tasks = JoinSet::new();
    for (index, (link, local)) in links.into_iter().enumerate() {
        let group = index / SOCKETS;
        let Some(&seconds) = silences.get(group) else {
            break;
        };
        // One byte of the transaction names the socket; a run has at most 24.
        let socket = u8::try_from(index).unwrap_or(u8::MAX);
        let hosts = Arc::clone(&hosts);
        let silence = Duration::from_secs(u64::from(seconds));
        tasks.spawn(async move {
            let (seen, address) = probe(&link, local, socket, &hosts, silence, try_wait).await;
            (group, seen, address)
        });
    }
    let mut reports = Vec::with_capacity(tasks.len());
    while let Some(report) = tasks.join_next().await {
        reports.push(report.map_err(|error| format!("a measurement failed: {error}"))?);
    }
    if reports.iter().all(|(_, seen, _)| *seen == Seen::Unanswered) {
        return Err("no DHT bootstrap host answered".to_owned());
    }
    Ok(lines(silences, &reports, show_address))
}

/// Ping, silence, ping again. Nothing is sent or read between the two pings.
async fn probe<L: Link>(
    link: &L,
    local: u16,
    socket: u8,
    hosts: &[SocketAddrV4],
    silence: Duration,
    try_wait: Duration,
) -> (Seen, Option<Ipv4Addr>) {
    let id = random_id();
    let Some((host, first)) = exchange(link, &id, [socket, 0], hosts, try_wait).await else {
        return (Seen::Unanswered, None);
    };
    sleep(silence).await;
    // Another transaction: a late reply to the first ping cannot pass for the second answer.
    let second = exchange(link, &id, [socket, 1], &[host], try_wait).await;
    let seen = match second {
        None => Seen::Lost,
        Some((_, second)) if second != first => Seen::Changed,
        Some(_) if first.port() == local => Seen::Preserved,
        Some(_) => Seen::Kept,
    };
    (seen, Some(*first.ip()))
}

/// Pings `hosts`, up to `TRIES` times, until one reports the external endpoint; returns that host
/// and the endpoint.
async fn exchange<L: Link>(
    link: &L,
    id: &[u8; 20],
    transaction: [u8; 2],
    hosts: &[SocketAddrV4],
    try_wait: Duration,
) -> Option<(SocketAddrV4, SocketAddrV4)> {
    let packet = ping_packet(id, transaction);
    let mut buffer = [0_u8; MAX_PACKET];
    for _ in 0..TRIES {
        for host in hosts {
            link.post(&packet, *host).await;
        }
        let deadline = Instant::now() + try_wait;
        loop {
            match timeout_at(deadline, link.fetch(&mut buffer)).await {
                Ok(Ok((length, SocketAddr::V4(from)))) => {
                    if hosts.contains(&from)
                        && let Some(seen) = external_endpoint(&buffer[..length], transaction)
                    {
                        return Some((from, seen));
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(_)) => {
                    sleep_until(deadline).await;
                    break;
                }
                Err(_) => break,
            }
        }
    }
    None
}

/// One line per silence time and a summary. A silence is `changed` unless more of its sockets kept
/// the mapping than lost it.
fn lines(silences: &[u16], reports: &[Report], show_address: bool) -> Vec<String> {
    let mut lines = Vec::with_capacity(silences.len() + 1);
    let (mut longest_kept, mut shortest_changed) = (None, None);
    let mut preserved_total = 0;
    for (group, &seconds) in silences.iter().enumerate() {
        let of_group = || reports.iter().filter(move |report| report.0 == group);
        let count = |wanted: Seen| of_group().filter(|report| report.1 == wanted).count();
        let (kept, changed) = (count(Seen::Kept), count(Seen::Changed));
        let (preserved, lost) = (count(Seen::Preserved), count(Seen::Lost));
        let unanswered = count(Seen::Unanswered);
        preserved_total += preserved;
        let result = if changed > 0 && changed >= kept {
            shortest_changed.get_or_insert(seconds);
            "changed"
        } else if kept > 0 {
            longest_kept = Some(seconds);
            "kept"
        } else if preserved > 0 {
            "preserved"
        } else if lost > 0 {
            "lost"
        } else {
            "unknown"
        };
        let mut line = format!(
            "nat-lifetime silence_s={seconds} result={result} sockets={} kept={kept} \
             changed={changed} preserved={preserved} lost={lost} unanswered={unanswered}",
            of_group().count()
        );
        if show_address {
            let mut addresses: Vec<Ipv4Addr> = of_group().filter_map(|report| report.2).collect();
            addresses.sort_unstable();
            addresses.dedup();
            if !addresses.is_empty() {
                let named: Vec<String> = addresses.iter().map(Ipv4Addr::to_string).collect();
                line.push_str(&format!(" external_ip={}", named.join(",")));
            }
        }
        lines.push(line);
    }
    let conclusive = longest_kept.is_some() || shortest_changed.is_some();
    let named = |value: Option<u16>| match value {
        Some(seconds) => seconds.to_string(),
        None if conclusive => "none".to_owned(),
        None => "unknown".to_owned(),
    };
    let consistent = match (longest_kept, shortest_changed) {
        _ if !conclusive => "unknown",
        (Some(kept), Some(changed)) if changed < kept => "no",
        _ => "yes",
    };
    lines.push(format!(
        "nat-lifetime summary longest_kept_s={} shortest_changed_s={} consistent={consistent} \
         preserved={preserved_total}",
        named(longest_kept),
        named(shortest_changed),
    ));
    lines
}

#[cfg(test)]
mod tests;
