//! Tests of the mapping lifetime measurement: a fake NAT and host in memory under paused time for
//! the timing and the verdicts, and a fake host on the loopback for the real sockets.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::super::super::nat_ports::top_level_bytes;
use super::{
    DEFAULT_SILENCES, Link, MAX_SILENCE_SECONDS, MAX_SILENCES, SOCKETS, TRIES, TRY_WAIT, lines,
    measure, ordered,
};

const HOST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 6881);
const EXTERNAL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
const FIRST_LOCAL: u16 = 1000;

/// A response that reports `seen` as the sender's endpoint.
fn reply(transaction: &[u8], seen: SocketAddrV4) -> Vec<u8> {
    let mut packet = b"d2:ip6:".to_vec();
    packet.extend_from_slice(&seen.ip().octets());
    packet.extend_from_slice(&seen.port().to_be_bytes());
    packet.extend_from_slice(b"1:rd2:id20:");
    packet.extend_from_slice(&[7; 20]);
    packet.extend_from_slice(b"e1:t2:");
    packet.extend_from_slice(transaction);
    packet.extend_from_slice(b"1:y1:re");
    packet
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Host {
    Answers,
    Silent,
    /// Answers the first ping twice and nothing after it: a late duplicate stays in the socket.
    DuplicatesThenSilent,
    /// Ignores the first two sends of each ping.
    AnswersThirdSend,
}

#[derive(Default)]
struct State {
    /// Per local port: the last send and the external port.
    mappings: HashMap<u16, (Instant, u16)>,
    /// Every send: the time, the local port and the ping phase.
    sent: Vec<(Instant, u16, u8)>,
    created: u16,
}

struct Nat {
    lifetime: Duration,
    preserve: bool,
    host: Host,
    state: Mutex<State>,
    open: AtomicUsize,
}

struct FakeLink {
    nat: Arc<Nat>,
    local: u16,
    replies: mpsc::UnboundedSender<Vec<u8>>,
    inbox: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl Drop for FakeLink {
    fn drop(&mut self) {
        self.nat.open.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Link for FakeLink {
    async fn post(&self, packet: &[u8], to: SocketAddrV4) {
        assert_eq!(to, HOST);
        let transaction = top_level_bytes(packet, b"t").expect("a transaction");
        let phase = transaction[1];
        let now = Instant::now();
        let mut state = self.nat.state.lock().unwrap();
        state.sent.push((now, self.local, phase));
        let known = state.mappings.get(&self.local).copied();
        let external = match known {
            Some((last, port)) if now - last <= self.nat.lifetime => port,
            _ if self.nat.preserve => self.local,
            _ => {
                state.created += 1;
                40_000 + state.created
            }
        };
        state.mappings.insert(self.local, (now, external));
        let sends = state
            .sent
            .iter()
            .filter(|send| send.1 == self.local && send.2 == phase)
            .count();
        let copies = match self.nat.host {
            Host::Answers => 1,
            Host::Silent => 0,
            Host::DuplicatesThenSilent if phase == 0 => 2,
            Host::DuplicatesThenSilent => 0,
            Host::AnswersThirdSend => usize::from(sends == usize::from(TRIES)),
        };
        for _ in 0..copies {
            let _ = self
                .replies
                .send(reply(transaction, SocketAddrV4::new(EXTERNAL, external)));
        }
    }

    async fn fetch(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let packet = self.inbox.lock().await.recv().await.expect("a sender");
        buffer[..packet.len()].copy_from_slice(&packet);
        Ok((packet.len(), SocketAddr::V4(HOST)))
    }
}

type Links = Vec<(FakeLink, u16)>;

fn fake(lifetime_s: u64, preserve: bool, host: Host, count: usize) -> (Arc<Nat>, Links) {
    let nat = Arc::new(Nat {
        lifetime: Duration::from_secs(lifetime_s),
        preserve,
        host,
        state: Mutex::default(),
        open: AtomicUsize::new(count),
    });
    let links = (FIRST_LOCAL..)
        .take(count)
        .map(|local| {
            let (replies, inbox) = mpsc::unbounded_channel();
            let link = FakeLink {
                nat: Arc::clone(&nat),
                local,
                replies,
                inbox: tokio::sync::Mutex::new(inbox),
            };
            (link, local)
        })
        .collect();
    (nat, links)
}

async fn run(links: Links, silences: &[u16]) -> Result<Vec<String>, String> {
    measure(links, vec![HOST], silences, TRY_WAIT, false).await
}

#[tokio::test(start_paused = true)]
async fn the_default_silences_run_together_and_find_the_expiry() {
    let count = DEFAULT_SILENCES.len() * SOCKETS;
    assert_eq!(count, 24);
    let (_, links) = fake(32, false, Host::Answers, count);
    let started = Instant::now();
    let lines = run(links, &DEFAULT_SILENCES).await.unwrap();
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(90) && took < Duration::from_secs(95),
        "{took:?}"
    );
    assert_eq!(lines.len(), DEFAULT_SILENCES.len() + 1);
    assert_eq!(
        lines[4],
        "nat-lifetime silence_s=30 result=kept sockets=3 kept=3 changed=0 preserved=0 lost=0 \
         unanswered=0"
    );
    assert!(lines[5].starts_with("nat-lifetime silence_s=45 result=changed "));
    assert_eq!(
        lines[8],
        "nat-lifetime summary longest_kept_s=30 shortest_changed_s=45 consistent=yes preserved=0"
    );
}

#[tokio::test(start_paused = true)]
async fn a_port_preserving_nat_gives_no_conclusion() {
    let (_, links) = fake(20, true, Host::Answers, 2 * SOCKETS);
    let lines = run(links, &[10, 60]).await.unwrap();
    assert!(lines[0].contains("result=preserved"), "{lines:?}");
    assert!(lines[1].contains("result=preserved"), "{lines:?}");
    assert_eq!(
        lines[2],
        "nat-lifetime summary longest_kept_s=unknown shortest_changed_s=unknown \
         consistent=unknown preserved=6"
    );
}

#[tokio::test(start_paused = true)]
async fn nothing_is_sent_on_a_silent_socket_between_the_two_pings() {
    let (nat, links) = fake(100, false, Host::Answers, SOCKETS);
    run(links, &[60]).await.unwrap();
    let state = nat.state.lock().unwrap();
    assert_eq!(state.sent.len(), 2 * SOCKETS);
    for local in (FIRST_LOCAL..).take(SOCKETS) {
        let of_socket: Vec<_> = state.sent.iter().filter(|send| send.1 == local).collect();
        assert_eq!(of_socket.len(), 2);
        assert_eq!((of_socket[0].2, of_socket[1].2), (0, 1));
        // The timer of the runtime rounds up to a millisecond.
        let gap = of_socket[1].0 - of_socket[0].0;
        assert!(gap >= Duration::from_secs(60) && gap < Duration::from_millis(60_010));
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_first_reply_is_not_taken_for_the_second_and_tries_are_bounded() {
    let (nat, links) = fake(100, false, Host::DuplicatesThenSilent, SOCKETS);
    let lines = run(links, &[10]).await.unwrap();
    assert_eq!(
        lines[0],
        "nat-lifetime silence_s=10 result=lost sockets=3 kept=0 changed=0 preserved=0 lost=3 \
         unanswered=0"
    );
    assert!(lines[1].contains("longest_kept_s=unknown"), "{lines:?}");
    let sent = &nat.state.lock().unwrap().sent;
    assert_eq!(sent.len(), SOCKETS * (1 + usize::from(TRIES)));
}

#[tokio::test(start_paused = true)]
async fn the_third_send_of_a_ping_still_counts() {
    let (nat, links) = fake(100, false, Host::AnswersThirdSend, SOCKETS);
    let lines = run(links, &[10]).await.unwrap();
    assert!(
        lines[0].contains("result=kept sockets=3 kept=3"),
        "{lines:?}"
    );
    assert_eq!(
        nat.state.lock().unwrap().sent.len(),
        SOCKETS * 2 * usize::from(TRIES)
    );
}

#[tokio::test(start_paused = true)]
async fn the_longest_silence_stays_within_the_bound_even_with_every_retry() {
    let (_, links) = fake(200, false, Host::AnswersThirdSend, SOCKETS);
    let started = Instant::now();
    run(links, &[MAX_SILENCE_SECONDS]).await.unwrap();
    // Three seconds are left for resolving the host names.
    assert!(started.elapsed() <= Duration::from_secs(107));
}

#[tokio::test(start_paused = true)]
async fn a_host_that_never_answers_is_an_error_without_waiting_for_the_silence() {
    let (_, links) = fake(100, false, Host::Silent, SOCKETS);
    let started = Instant::now();
    let error = run(links, &[90]).await.unwrap_err();
    assert_eq!(error, "no DHT bootstrap host answered");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn dropping_the_run_closes_every_socket() {
    let (nat, links) = fake(100, false, Host::Answers, SOCKETS);
    let cancelled = tokio::time::timeout(Duration::from_secs(5), run(links, &[90])).await;
    assert!(cancelled.is_err());
    // Aborted tasks are dropped when the scheduler next reaches them.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(nat.open.load(Ordering::SeqCst), 0);
}

#[test]
fn a_change_wins_a_tie_and_a_shorter_change_than_a_kept_silence_is_named() {
    use super::Seen::{Changed, Kept, Lost, Unanswered};
    let reports = [
        (0, Kept, None),
        (0, Changed, None),
        (0, Lost, None),
        (1, Kept, Some(EXTERNAL)),
        (1, Kept, Some(EXTERNAL)),
        (1, Changed, Some(EXTERNAL)),
        (2, Unanswered, None),
    ];
    let lines = lines(&[10, 20, 30], &reports, true);
    assert!(lines[0].contains("result=changed"), "{lines:?}");
    assert!(lines[1].contains("result=kept"), "{lines:?}");
    assert!(lines[1].ends_with(" external_ip=203.0.113.5"), "{lines:?}");
    assert!(lines[2].contains("result=unknown"), "{lines:?}");
    assert_eq!(
        lines[3],
        "nat-lifetime summary longest_kept_s=20 shortest_changed_s=10 consistent=no preserved=0"
    );
}

#[test]
fn silences_are_bounded_sorted_and_unrepeated() {
    assert_eq!(ordered(&[30, 10, 30]).unwrap(), [10, 30]);
    assert!(ordered(&[]).is_err());
    assert!(ordered(&[0]).is_err());
    assert!(ordered(&[MAX_SILENCE_SECONDS + 1]).is_err());
    assert!(ordered(&[1; MAX_SILENCES + 1]).is_err());
}

/// Real sockets: a fake host that reports port `base` to the first ping of a sender and `base +
/// shift` to the second.
#[tokio::test]
async fn real_sockets_compare_the_two_answers_of_one_host() {
    for (shift, expected) in [(0, "result=kept"), (1, "result=changed")] {
        let host = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(address) = host.local_addr().unwrap() else {
            panic!("an IPv4 socket");
        };
        let senders = Arc::new(Mutex::new(Vec::new()));
        let seen_by_host = Arc::clone(&senders);
        let server = tokio::spawn(async move {
            let mut buffer = [0_u8; 1500];
            while let Ok((length, from)) = host.recv_from(&mut buffer).await {
                let Some(&[socket, phase]) = top_level_bytes(&buffer[..length], b"t") else {
                    continue;
                };
                seen_by_host.lock().unwrap().push((from, phase));
                // Port 1 is never a local port of a fresh socket.
                let seen = SocketAddrV4::new(EXTERNAL, 1 + u16::from(phase) * shift);
                let _ = host.send_to(&reply(&[socket, phase], seen), from).await;
            }
        });
        let mut links = Vec::new();
        for _ in 0..SOCKETS {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let local = socket.local_addr().unwrap().port();
            links.push((socket, local));
        }
        // A zero silence: the fake host alone decides what the second answer says.
        let lines = measure(links, vec![address], &[0], TRY_WAIT, false)
            .await
            .unwrap();
        assert!(lines[0].contains(expected), "{lines:?}");
        server.abort();
        let senders = senders.lock().unwrap();
        assert_eq!(senders.len(), 2 * SOCKETS);
        for (from, _) in senders.iter() {
            let phases: Vec<u8> = senders
                .iter()
                .filter(|sender| sender.0 == *from)
                .map(|sender| sender.1)
                .collect();
            assert_eq!(phases, [0, 1], "one socket pings twice");
        }
    }
}
