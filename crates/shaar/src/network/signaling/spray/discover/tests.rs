//! Contract of the endpoint discovery against a model of the DHT nodes, on a paused clock.

use std::io;

use super::*;

const PUBLIC_NODE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 6881);
const OTHER_NODE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 8), 6881);
const SEEN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 40_001);

/// An answer of a DHT node: the `ip` field names `seen`, the transaction id is `tx`.
fn answer(seen: SocketAddrV4, tx: [u8; 2]) -> Vec<u8> {
    let mut bytes = b"d2:ip6:".to_vec();
    bytes.extend_from_slice(&seen.ip().octets());
    bytes.extend_from_slice(&seen.port().to_be_bytes());
    bytes.extend_from_slice(b"1:rd2:id20:");
    bytes.extend_from_slice(&[7_u8; 20]);
    bytes.extend_from_slice(b"e1:t2:");
    bytes.extend_from_slice(&tx);
    bytes.extend_from_slice(b"1:y1:re");
    bytes
}

#[derive(Clone, Copy, PartialEq)]
enum Quirk {
    None,
    /// The answer comes from another address than the one asked.
    OtherSource,
    /// The answer carries another transaction id.
    OtherTransaction,
    /// Every receive fails.
    ReceiveFails,
}

/// A model of the DHT nodes: those in `answering` answer after `rtt`, the others stay silent.
struct Dht {
    answering: Vec<SocketAddrV4>,
    quirk: Quirk,
    rtt: Duration,
    /// Nodes whose next datagram is lost, once per entry.
    lost: Vec<SocketAddrV4>,
    /// What [`OTHER_NODE`] names; the others name [`SEEN`].
    other_seen: SocketAddrV4,
    inbox: Vec<(Instant, Vec<u8>, SocketAddrV4)>,
    sent: Vec<(Vec<u8>, SocketAddrV4)>,
}

impl Dht {
    fn new(answering: &[SocketAddrV4], quirk: Quirk) -> Self {
        Self {
            answering: answering.to_vec(),
            quirk,
            rtt: Duration::ZERO,
            lost: Vec::new(),
            other_seen: SEEN,
            inbox: Vec::new(),
            sent: Vec::new(),
        }
    }

    fn sent_to(&self, node: SocketAddrV4) -> usize {
        self.sent.iter().filter(|(_, to)| *to == node).count()
    }
}

impl Datagrams for Dht {
    async fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.sent.push((bytes.to_vec(), to));
        if let Some(at) = self.lost.iter().position(|node| *node == to) {
            self.lost.remove(at);
        } else if self.answering.contains(&to) {
            let at = bytes.len() - 7 - 2;
            let mut tx = [bytes[at], bytes[at + 1]];
            if self.quirk == Quirk::OtherTransaction {
                tx[0] ^= 0xff;
            }
            let from = if self.quirk == Quirk::OtherSource {
                OTHER_NODE
            } else {
                to
            };
            let seen = if to == OTHER_NODE {
                self.other_seen
            } else {
                SEEN
            };
            self.inbox
                .push((Instant::now() + self.rtt, answer(seen, tx), from));
        }
        Ok(())
    }

    /// Cancel-safe: a datagram leaves the inbox only after the wait for it.
    async fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddrV4)> {
        if self.quirk == Quirk::ReceiveFails {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        let Some(first) = self.inbox.iter().map(|(at, ..)| *at).min() else {
            return std::future::pending().await;
        };
        tokio::time::sleep_until(first).await;
        let index = self
            .inbox
            .iter()
            .position(|(at, ..)| *at == first)
            .expect("the datagram waited for");
        let (_, bytes, from) = self.inbox.remove(index);
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok((bytes.len(), from))
    }
}

/// One run over `nodes`, with what it found and how long it took.
async fn run(dht: &mut Dht, nodes: &[SocketAddrV4], classify: bool) -> (Option<Found>, Duration) {
    let started = Instant::now();
    let found = discover(
        dht,
        nodes,
        &mut Rng::seeded(2),
        &Counters::new(),
        later(),
        classify,
    )
    .await;
    (found, started.elapsed())
}

const PLAIN: Option<Found> = Some(Found {
    endpoint: SEEN,
    role: None,
});

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

#[test]
fn known_nodes_are_instance_scoped_and_truncated_to_max_pings() {
    let left = [
        PUBLIC_NODE,
        OTHER_NODE,
        SEEN,
        SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 6881),
    ];
    let right = [
        SEEN,
        PUBLIC_NODE,
        OTHER_NODE,
        SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 6881),
    ];
    let left_nodes = remember_nodes(&left);
    let right_nodes = remember_nodes(&right);

    assert_eq!(left_nodes.get(), &left[..MAX_PINGS]);
    assert_eq!(right_nodes.get(), &right[..MAX_PINGS]);
    assert_ne!(left_nodes.get(), right_nodes.get());
    assert_eq!(left_nodes.get().len(), MAX_PINGS);
    assert_eq!(right_nodes.get().len(), MAX_PINGS);
}

#[test]
fn a_ping_has_the_exact_wire_form() {
    let bytes = ping(&[9; 20], [1, 2]);
    let mut expected = b"d1:ad2:id20:".to_vec();
    expected.extend_from_slice(&[9; 20]);
    expected.extend_from_slice(b"e1:q4:ping1:t2:\x01\x021:y1:qe");
    assert_eq!(bytes, expected);
    assert_eq!(bytes.len(), PING_LEN);
}

#[test]
fn the_endpoint_is_read_from_an_answer_for_its_transaction_only() {
    assert_eq!(read_endpoint(&answer(SEEN, [3, 4]), [3, 4]), Some(SEEN));
    assert_eq!(read_endpoint(&answer(SEEN, [3, 4]), [3, 5]), None);
}

#[test]
fn hostile_answers_give_no_endpoint_and_never_panic() {
    let good = answer(SEEN, [3, 4]);
    // Every prefix of a good answer is cut short.
    for length in 0..good.len() {
        assert_eq!(read_endpoint(&good[..length], [3, 4]), None, "{length}");
    }
    let cases: [&[u8]; 9] = [
        b"",
        b"le",
        b"d2:ip5:abcde1:t2:\x03\x041:y1:re",
        b"d2:ip7:abcdefg1:t2:\x03\x041:y1:re",
        b"d1:rd2:id20:aaaaaaaaaaaaaaaaaaaae1:t2:\x03\x041:y1:re",
        b"d2:ip6:\xc6\x33\x64\x09\x9c\x411:t2:\x03\x041:y1:ee",
        b"d2:ip6:\xc6\x33\x64\x09\x00\x001:t2:\x03\x041:y1:re",
        b"d2:ip6:\xe0\x00\x00\x01\x9c\x411:t2:\x03\x041:y1:re",
        b"d2:ip6:\x00\x00\x00\x00\x9c\x411:t2:\x03\x041:y1:re",
    ];
    for case in cases {
        assert_eq!(read_endpoint(case, [3, 4]), None, "{case:?}");
    }
    let mut nested = b"d1:x".to_vec();
    nested.extend(std::iter::repeat_n(b'l', 200));
    assert_eq!(read_endpoint(&nested, [3, 4]), None);
    let mut long = good.clone();
    long.resize(ANSWER_MAX + 1, b'0');
    assert_eq!(read_endpoint(&long, [3, 4]), None);
    let mut rng = Rng::seeded(21);
    for _ in 0..5000 {
        let length = rng.below(80) as usize;
        let bytes: Vec<u8> = (0..length).map(|_| rng.next_u64() as u8).collect();
        let _ = read_endpoint(&bytes, [3, 4]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_node_that_names_the_endpoint_gives_it_back_for_one_ping() {
    let mut dht = Dht::new(&[PUBLIC_NODE], Quirk::None);
    let counters = Counters::new();
    let found = discover(
        &mut dht,
        &[PUBLIC_NODE],
        &mut Rng::seeded(1),
        &counters,
        later(),
        false,
    )
    .await;
    assert_eq!(found, PLAIN);
    assert_eq!(dht.sent.len(), 1);
    let report = counters.report();
    assert_eq!(
        report.sent_bytes,
        (PING_LEN + super::super::UDP_IPV4_HEADER) as u64
    );
    assert_eq!(report.probes, 0, "a ping is not a probe of the trial");
    assert_eq!(report.recv_datagrams, 1);
}

#[tokio::test(start_paused = true)]
async fn all_nodes_are_asked_at_once_and_a_silent_one_costs_no_time() {
    let mut dht = Dht::new(&[OTHER_NODE], Quirk::None);
    dht.rtt = ms(100);
    let (found, took) = run(&mut dht, &[PUBLIC_NODE, OTHER_NODE], false).await;
    assert_eq!(found, PLAIN);
    assert_eq!(took, ms(100));
    assert_eq!(dht.sent.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_lost_ping_is_sent_again_after_400_ms() {
    let mut dht = Dht::new(&[PUBLIC_NODE], Quirk::None);
    dht.rtt = ms(300);
    dht.lost = vec![PUBLIC_NODE];
    let (found, took) = run(&mut dht, &[PUBLIC_NODE], false).await;
    assert_eq!(found, PLAIN);
    assert_eq!(took, ms(700));
    assert_eq!(dht.sent.len(), 2);
    assert_eq!(dht.sent[0].0, dht.sent[1].0, "the same ping again");
}

#[tokio::test(start_paused = true)]
async fn an_answer_to_the_first_ping_counts_after_a_resend() {
    let mut dht = Dht::new(&[PUBLIC_NODE], Quirk::None);
    dht.rtt = ms(1100);
    let (found, took) = run(&mut dht, &[PUBLIC_NODE], false).await;
    assert_eq!(found, PLAIN);
    assert_eq!(took, ms(1100));
    assert_eq!(dht.sent.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn with_no_answer_at_most_six_datagrams_go_out_in_three_seconds() {
    let third = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 6881);
    let cases: [(&[SocketAddrV4], usize, usize); 3] = [
        (&[PUBLIC_NODE], 3, 3),
        (&[PUBLIC_NODE, OTHER_NODE, PUBLIC_NODE], 6, 3),
        (&[PUBLIC_NODE, OTHER_NODE, third, SEEN], 6, 2),
    ];
    for (nodes, sent, to_first) in cases {
        let mut dht = Dht::new(&[], Quirk::None);
        let (found, took) = run(&mut dht, nodes, true).await;
        assert_eq!(found, None);
        assert_eq!(took, DISCOVER_WINDOW);
        assert_eq!(dht.sent.len(), sent);
        assert_eq!(dht.sent_to(PUBLIC_NODE), to_first);
        assert_eq!(dht.sent_to(SEEN), 0, "no node past the third");
    }
}

#[tokio::test(start_paused = true)]
async fn a_short_deadline_ends_the_resends() {
    let mut dht = Dht::new(&[], Quirk::None);
    let started = Instant::now();
    let found = discover(
        &mut dht,
        &[PUBLIC_NODE],
        &mut Rng::seeded(8),
        &Counters::new(),
        started + ms(500),
        false,
    )
    .await;
    assert_eq!(found, None);
    assert_eq!(started.elapsed(), ms(500));
    assert_eq!(dht.sent.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn two_nodes_tell_the_role_and_one_answer_tells_none() {
    let moved = SocketAddrV4::new(*SEEN.ip(), SEEN.port() + 1);
    for (other_seen, role) in [(SEEN, Role::Easy), (moved, Role::Hard)] {
        let mut dht = Dht::new(&[PUBLIC_NODE, OTHER_NODE], Quirk::None);
        dht.rtt = ms(300);
        dht.other_seen = other_seen;
        let (found, took) = run(&mut dht, &[PUBLIC_NODE, OTHER_NODE], true).await;
        let expected = Found {
            endpoint: SEEN,
            role: Some(role),
        };
        assert_eq!((found, took), (Some(expected), ms(300)));
    }
    // The second node is silent: it is waited for 300 ms and no more.
    let mut dht = Dht::new(&[PUBLIC_NODE], Quirk::None);
    let (found, took) = run(&mut dht, &[PUBLIC_NODE, OTHER_NODE], true).await;
    assert_eq!((found, took), (PLAIN, SECOND_WAIT));
    assert_eq!(dht.sent.len(), 2, "no resend once a node answered");
    // Without the question the first answer ends the run.
    let mut dht = Dht::new(&[PUBLIC_NODE, OTHER_NODE], Quirk::None);
    dht.other_seen = moved;
    let (found, took) = run(&mut dht, &[PUBLIC_NODE, OTHER_NODE], false).await;
    assert_eq!((found, took), (PLAIN, Duration::ZERO));
}

#[tokio::test(start_paused = true)]
async fn two_ports_of_one_address_are_not_asked_to_tell_the_role() {
    let same = SocketAddrV4::new(*PUBLIC_NODE.ip(), PUBLIC_NODE.port() + 1);
    let mut dht = Dht::new(&[PUBLIC_NODE, same], Quirk::None);
    let (found, took) = run(&mut dht, &[PUBLIC_NODE, same], true).await;
    assert_eq!((found, took), (PLAIN, Duration::ZERO));
}

#[tokio::test(start_paused = true)]
async fn an_answer_from_another_address_or_for_another_transaction_does_not_count() {
    for quirk in [Quirk::OtherSource, Quirk::OtherTransaction] {
        let mut dht = Dht::new(&[PUBLIC_NODE], quirk);
        let (found, _) = run(&mut dht, &[PUBLIC_NODE], false).await;
        assert_eq!(found, None);
    }
}

#[tokio::test(start_paused = true)]
async fn a_socket_whose_receives_only_fail_ends_the_run_at_once() {
    let mut dht = Dht::new(&[PUBLIC_NODE], Quirk::ReceiveFails);
    let (found, took) = run(&mut dht, &[PUBLIC_NODE], false).await;
    assert_eq!((found, took), (None, Duration::ZERO));
    assert_eq!(dht.sent.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_node_the_probe_policy_denies_is_never_pinged_and_the_deadline_is_kept() {
    let multicast = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 6881);
    let mut dht = Dht::new(&[multicast], Quirk::None);
    let found = discover(
        &mut dht,
        &[multicast],
        &mut Rng::seeded(5),
        &Counters::new(),
        later(),
        false,
    )
    .await;
    assert_eq!(found, None);
    assert!(dht.sent.is_empty());
    let mut dht = Dht::new(&[PUBLIC_NODE], Quirk::None);
    let past = Instant::now();
    let found = discover(
        &mut dht,
        &[PUBLIC_NODE],
        &mut Rng::seeded(6),
        &Counters::new(),
        past,
        false,
    )
    .await;
    assert_eq!(found, None);
    assert!(dht.sent.is_empty(), "no ping after the deadline");
}

#[tokio::test(start_paused = true)]
async fn the_byte_cap_stops_the_pings() {
    let mut dht = Dht::new(&[PUBLIC_NODE], Quirk::None);
    let cap = (PING_LEN + super::super::UDP_IPV4_HEADER) as u64 - 1;
    let counters = Counters::with_cap(cap);
    let found = discover(
        &mut dht,
        &[PUBLIC_NODE],
        &mut Rng::seeded(7),
        &counters,
        later(),
        false,
    )
    .await;
    assert_eq!(found, None);
    assert!(dht.sent.is_empty());
    assert_eq!(counters.report().sent_bytes, 0);
}
