//! The external endpoint of a spray socket, learned from the DHT nodes (leaf BDAY-1b-2). An easy
//! side must tell the hard side where to write, and the DHT votes describe the Mainline socket,
//! not this one. A DHT node names the endpoint it saw in the `ip` field of its answers (BEP 42,
//! the same field the votes of the product are made of), so a `ping` from the spray socket to the
//! configured bootstrap hosts is enough. All nodes are asked at once and the silent ones again;
//! at most [`MAX_SENDS`] datagrams of [`PING_LEN`] bytes go out, in [`DISCOVER_WINDOW`] at most,
//! to the hosts the operator configured for the DHT; it is not a probe of ports and not a probe
//! of the peer. Each composed identity carries its own immutable `KnownNodes` set.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use super::run::Datagrams;
use super::{Counters, Rng, Role};
use crate::network::observe;
use crate::network::signaling::punch::peer_claimed_probe_allowed;

/// Most nodes one discovery asks.
pub(crate) const MAX_PINGS: usize = 3;
/// Most datagrams one discovery sends, resends included.
pub(crate) const MAX_SENDS: usize = 6;
/// Longest one discovery runs.
pub(crate) const DISCOVER_WINDOW: Duration = Duration::from_secs(3);
/// When the unanswered pings are sent again, counted from the start.
const RESENDS: [Duration; 2] = [Duration::from_millis(400), Duration::from_millis(1200)];
/// How long a second node is waited for when the two answers are to tell the role.
pub(crate) const SECOND_WAIT: Duration = Duration::from_millis(300);
/// Length of the node id and of the transaction id in a ping.
const ID_LEN: usize = 20;
const TX_LEN: usize = 2;
/// Exact length of a ping: `d1:ad2:id20:<id>e1:q4:ping1:t2:<tx>1:y1:qe`.
pub(crate) const PING_LEN: usize = 56;
/// Most bytes of an answer that are read.
const ANSWER_MAX: usize = 512;

/// A ping query with the given node id and transaction id.
pub(crate) fn ping(id: &[u8; ID_LEN], tx: [u8; TX_LEN]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PING_LEN);
    bytes.extend_from_slice(b"d1:ad2:id20:");
    bytes.extend_from_slice(id);
    bytes.extend_from_slice(b"e1:q4:ping1:t2:");
    bytes.extend_from_slice(&tx);
    bytes.extend_from_slice(b"1:y1:qe");
    bytes
}

/// Reads one bencoded item at `at`, returning its end. Only what an answer holds is understood:
/// byte strings, integers, lists and dictionaries; depth and length are bounded, anything else is
/// `None`.
fn skip(bytes: &[u8], at: usize, depth: u8) -> Option<usize> {
    if depth > 4 {
        return None;
    }
    match *bytes.get(at)? {
        b'i' => {
            let end = at + 1 + bytes.get(at + 1..)?.iter().position(|b| *b == b'e')?;
            (end > at + 1).then_some(end + 1)
        }
        b'l' | b'd' => {
            let mut cursor = at + 1;
            while *bytes.get(cursor)? != b'e' {
                cursor = skip(bytes, cursor, depth + 1)?;
            }
            Some(cursor + 1)
        }
        b'0'..=b'9' => {
            let (start, length) = string(bytes, at)?;
            start.checked_add(length)
        }
        _ => None,
    }
}

/// The start and the length of the byte string at `at`.
fn string(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    let colon = at + bytes.get(at..)?.iter().position(|b| *b == b':')?;
    let digits = bytes.get(at..colon)?;
    if digits.is_empty() || digits.len() > 4 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let length: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let start = colon + 1;
    (start.checked_add(length)? <= bytes.len()).then_some((start, length))
}

/// The endpoint a DHT node named in its answer to the ping with transaction id `tx`: the `ip`
/// field of the top-level dictionary, six bytes (an IPv4 address and a big-endian port) that the
/// probe policy allows. `None` for anything else; never panics.
pub(crate) fn read_endpoint(bytes: &[u8], tx: [u8; TX_LEN]) -> Option<SocketAddrV4> {
    if bytes.len() > ANSWER_MAX || *bytes.first()? != b'd' {
        return None;
    }
    let mut cursor = 1;
    let mut endpoint = None;
    let mut answers = false;
    let mut replied = false;
    while *bytes.get(cursor)? != b'e' {
        let (key_start, key_length) = string(bytes, cursor)?;
        let key = &bytes[key_start..key_start + key_length];
        let value = key_start + key_length;
        let end = skip(bytes, value, 1)?;
        let item = &bytes[value..end];
        match key {
            b"ip" => {
                let (start, length) = string(item, 0)?;
                if length == 6 && start + length == item.len() {
                    let octets = &item[start..start + 6];
                    endpoint = Some(SocketAddrV4::new(
                        Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]),
                        u16::from_be_bytes([octets[4], octets[5]]),
                    ));
                }
            }
            b"t" => {
                let (start, length) = string(item, 0)?;
                answers = length == TX_LEN && item[start..start + length] == tx;
            }
            b"y" => {
                let (start, length) = string(item, 0)?;
                replied = length == 1 && item[start] == b'r';
            }
            _ => {}
        }
        cursor = end;
    }
    let endpoint = endpoint?;
    (answers
        && replied
        && endpoint.port() != 0
        && peer_claimed_probe_allowed(SocketAddr::V4(endpoint)))
    .then_some(endpoint)
}

/// The DHT hosts known to this process. Each composed identity has its own immutable set; callers
/// retain the Arc produced by `remember_nodes` rather than looking up process-global state.
#[derive(Clone, Debug, Default)]
pub(crate) struct KnownNodes(Arc<Vec<SocketAddrV4>>);

/// Remembers the configured DHT hosts of one DHT owner; at most [`MAX_PINGS`] are kept.
pub(crate) fn remember_nodes(nodes: &[SocketAddrV4]) -> KnownNodes {
    KnownNodes(Arc::new(nodes.iter().take(MAX_PINGS).copied().collect()))
}

impl KnownNodes {
    fn get(&self) -> &[SocketAddrV4] {
        &self.0
    }
}

/// What a discovery learned about its socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Found {
    /// The external endpoint that the first answer named.
    pub(crate) endpoint: SocketAddrV4,
    /// What two nodes of different addresses showed: one endpoint for both is the easy side,
    /// two are the hard side. `None` when not asked for or only one answered.
    pub(crate) role: Option<Role>,
}

/// A fresh spray socket and the external endpoint it has, learned from the DHT hosts this owner
/// was configured with (leaf BDAY-1b-4b: the easy side of either role). `None` when no host is
/// known, the socket cannot be bound or no host answers.
pub(crate) async fn open_socket(nodes: &KnownNodes) -> Option<(UdpSocket, SocketAddrV4)> {
    let (socket, found) = open_classified(nodes, false).await?;
    Some((socket, found.endpoint))
}

/// As [`open_socket`]; with `classify` the answers also say which side this device is. One
/// operator line says what the pings cost.
pub(crate) async fn open_classified(
    nodes: &KnownNodes,
    classify: bool,
) -> Option<(UdpSocket, Found)> {
    if nodes.get().is_empty() {
        return None;
    }
    let mut socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    let counters = Counters::new();
    let found = discover(
        &mut socket,
        nodes.get(),
        &mut Rng::from_os(),
        &counters,
        Instant::now() + DISCOVER_WINDOW,
        classify,
    )
    .await;
    let report = counters.report();
    observe::emit(format!(
        "shaar: spray discover pings={} sent_bytes={} recv_bytes={} found={}",
        report.sent_datagrams,
        report.sent_bytes,
        report.recv_bytes,
        if found.is_some() { "yes" } else { "no" }
    ));
    Some((socket, found?))
}

/// One node with the ping that is meant for it.
struct Asked {
    node: SocketAddrV4,
    query: Vec<u8>,
    tx: [u8; TX_LEN],
}

/// Asks at most [`MAX_PINGS`] configured DHT nodes at once for the endpoint this socket has
/// outside and repeats the pings at [`RESENDS`] while nobody answered, at most [`MAX_SENDS`]
/// datagrams in all. The run ends at `deadline` or after [`DISCOVER_WINDOW`], whichever is
/// earlier. Any answer from an asked node with that node's transaction id counts, however late
/// inside the run. With `classify` a node of another address gets [`SECOND_WAIT`] after the first
/// answer. Every datagram is booked against the caps.
pub(crate) async fn discover<P: Datagrams>(
    port: &mut P,
    nodes: &[SocketAddrV4],
    rng: &mut Rng,
    counters: &Counters,
    deadline: Instant,
    classify: bool,
) -> Option<Found> {
    let start = Instant::now();
    let end = deadline.min(start + DISCOVER_WINDOW);
    let mut asked: Vec<Asked> = Vec::with_capacity(MAX_PINGS);
    for node in nodes.iter().take(MAX_PINGS) {
        if !peer_claimed_probe_allowed((*node).into()) || asked.iter().any(|a| a.node == *node) {
            continue;
        }
        let mut id = [0_u8; ID_LEN];
        for chunk in id.chunks_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_be_bytes()[..chunk.len()]);
        }
        let word = rng.next_u64();
        let tx = [word as u8, (word >> 8) as u8];
        asked.push(Asked {
            node: *node,
            query: ping(&id, tx),
            tx,
        });
    }
    let mut buffer = [0_u8; ANSWER_MAX];
    let mut resends = RESENDS.iter();
    let mut due = Some(start);
    // The node and the endpoint of the first answer, while a second one is waited for.
    let mut first: Option<(SocketAddrV4, SocketAddrV4)> = None;
    let mut second_end = end;
    let (mut sends, mut errors) = (0, 0);
    while Instant::now() < end {
        if first.is_none() && due.is_some_and(|at| at <= Instant::now()) {
            for one in &asked {
                // A ping is not a probe of the trial: it books bytes but not a probe.
                if sends == MAX_SENDS || !counters.reserve_send(one.query.len(), false) {
                    break;
                }
                sends += 1;
                // A ping that could not be sent is repeated like a lost one.
                let _ = port.send_to(&one.query, one.node).await;
            }
            if sends == 0 {
                return None;
            }
            due = resends.next().map(|after| start + *after);
        }
        let until = match first {
            Some(_) => second_end,
            None => due.map_or(end, |at| at.min(end)),
        };
        match timeout_at(until, port.recv_from(&mut buffer)).await {
            Ok(Ok((length, from))) => {
                counters.note_recv(length);
                let Some(endpoint) = asked
                    .iter()
                    .find(|one| one.node == from)
                    .and_then(|one| read_endpoint(&buffer[..length], one.tx))
                else {
                    continue;
                };
                match first {
                    None => {
                        let other = asked.iter().any(|one| one.node.ip() != from.ip());
                        if !classify || !other {
                            return Some(Found {
                                endpoint,
                                role: None,
                            });
                        }
                        first = Some((from, endpoint));
                        second_end = end.min(Instant::now() + SECOND_WAIT);
                    }
                    Some((node, seen)) if node.ip() != from.ip() => {
                        let role = if seen == endpoint {
                            Role::Easy
                        } else {
                            Role::Hard
                        };
                        return Some(Found {
                            endpoint: seen,
                            role: Some(role),
                        });
                    }
                    Some(_) => {}
                }
            }
            // An unreachable node can surface as a receive error; a broken socket ends the run.
            Ok(Err(_)) => {
                errors += 1;
                if errors > MAX_SENDS {
                    break;
                }
            }
            Err(_) if first.is_some() => break,
            Err(_) => {}
        }
    }
    first.map(|(_, endpoint)| Found {
        endpoint,
        role: None,
    })
}

#[cfg(test)]
mod tests;
