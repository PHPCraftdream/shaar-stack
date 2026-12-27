//! Walk over the key-ordered port set of the peer (leaf SET-1, owner decision of 2026-11-18, which
//! replaced the ring scan of leaf NAT-2). A peer that could not tell its port, or whose port was
//! moved by a router mapping, still uses a port of the fixed set ([`crate::network::ports`]), and
//! the order in which it prefers them is a function of its own public key, which this side knows. So
//! the ports of the peer's set are probed on the peer's public address in that order, in slices of
//! [`SCAN_PORTS_PER_ATTEMPT`], one slice per attempt; nothing else is tried. A slice is probed by
//! ONE slotless QUIC handshake of [`crate::network::ProbeHandle`] that offers all its
//! addresses to the transport, as the transport is meant to be used (leaf BURST-2): the first
//! flight goes once to each address, not once per address per probe. The address on which the
//! handshake completed names the peer, and the ordinary dial follows.
//!
//! The Server walks the same way in the other direction (leaf SET-1d): a burst of its probes also
//! covers one slice of the Client's order on the public addresses the Client offered, so a Client
//! that took a port of its own order, or got one mapped by a router, is found without a message.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use super::{MAX_CANDIDATES, peer_claimed_probe_allowed};
use crate::config::address_scope::is_walkable_ipv4;
use crate::network::NetworkError;
use crate::network::signaling::ports;

/// Ports of the peer's ordered set probed by one attempt.
pub(crate) const SCAN_PORTS_PER_ATTEMPT: usize = 20;
/// Slices of the ordered set, one per attempt: slice `r` holds the ports `(r-1)*20 .. r*20` of the
/// peer's order, so the slices together are the whole set once.
pub(crate) const SCAN_RINGS: u32 = 5;
const _: () = assert!(SCAN_PORTS_PER_ATTEMPT * SCAN_RINGS as usize == ports::PORT_COUNT);
/// Bound of one slice probe: below one QUIC initial retransmission, so one datagram of about 1.2 KB
/// per address of the slice.
pub(crate) const SCAN_SLICE: Duration = Duration::from_millis(300);

/// Whether the address of a peer may be walked: a port and a walkable IPv4 address; a mapped
/// IPv6 address counts as its IPv4 form, other IPv6 addresses are not walked.
fn scan_centre(address: SocketAddr) -> bool {
    let IpAddr::V4(ip) = address.ip().to_canonical() else {
        return false;
    };
    address.port() != 0 && is_walkable_ipv4(ip)
}

/// Per composed identity's first answered punch epoch. Zero until its first scan.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScanEpoch(Arc<AtomicU32>);

impl ScanEpoch {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicU32::new(0)))
    }

    pub(crate) fn ring(&self, epoch: u32) -> u32 {
        ring_after(&self.0, epoch)
    }
}

fn ring_after(first: &AtomicU32, epoch: u32) -> u32 {
    let start = match first.compare_exchange(0, epoch, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => epoch,
        Err(existing) => existing,
    };
    epoch.wrapping_sub(start).wrapping_add(1)
}

/// The addresses of slice `ring` of the set that the peer with public key `peer_key` prefers, on
/// the address of `centre`, in the peer's order; the port of `centre` itself is left out because it
/// is dialed anyway. Empty outside slices `1..=SCAN_RINGS` or for an address that is not walked.
pub(crate) fn ring_addresses(
    centre: SocketAddr,
    peer_key: &[u8; 32],
    ring: u32,
) -> Vec<SocketAddr> {
    if !(1..=SCAN_RINGS).contains(&ring) || !scan_centre(centre) {
        return Vec::new();
    }
    let first = usize::try_from(ring - 1).unwrap_or(0) * SCAN_PORTS_PER_ATTEMPT;
    ports::order(peer_key)[first..first + SCAN_PORTS_PER_ATTEMPT]
        .iter()
        .filter(|&&port| port != centre.port())
        .map(|&port| SocketAddr::new(centre.ip(), port))
        .collect()
}

/// The counts-only trace line of one scan.
pub(crate) fn scan_line(role: &str, ring: u32, probed: usize, found: bool) -> String {
    format!(
        "shaar: {role} punch scan ring={ring} probed={probed} found={}",
        if found { "yes" } else { "no" }
    )
}

/// Slice walked by the `burst`-th probe burst of one peer (counted from 1): the slices are taken
/// in turn and then again, so a peer that keeps trying covers the whole set over and over.
pub(crate) fn walk_ring(burst: u32) -> u32 {
    (burst.max(1) - 1) % SCAN_RINGS + 1
}

/// Distinct public IP addresses of one peer that a burst walks; one more would only add probes.
const WALK_ADDRESSES: usize = 2;

/// The addresses a Server burst walks for slice `ring`: that slice of the peer's order on each of
/// the first [`WALK_ADDRESSES`] distinct public IP addresses among the peer's `candidates`, except
/// the candidates themselves (they are probed anyway).
pub(crate) fn walk_addresses(
    candidates: &[SocketAddr],
    peer_key: &[u8; 32],
    ring: u32,
) -> Vec<SocketAddr> {
    let mut hosts: Vec<IpAddr> = Vec::with_capacity(WALK_ADDRESSES);
    let mut walked = Vec::new();
    for &candidate in candidates {
        let host = candidate.ip().to_canonical();
        if hosts.len() == WALK_ADDRESSES || hosts.contains(&host) || !scan_centre(candidate) {
            continue;
        }
        hosts.push(host);
        walked.extend(
            ring_addresses(candidate, peer_key, ring)
                .into_iter()
                .filter(|address| !candidates.contains(address)),
        );
    }
    walked
}

/// The address on which one probe of the whole slice `addresses` completed, the probe bounded by
/// `slice`; `None` when it did not complete or the slice is empty. The slice is ONE call of `probe`
/// (leaf BURST-2): a probe per address would send the first flight of every probe to every
/// address, so the cost would grow with the square of the slice.
/// cancel-safe: yes — a cancelled call only drops the pending probe.
pub(crate) async fn answering_address<P, PFut>(
    addresses: Vec<SocketAddr>,
    slice: Duration,
    probe: &P,
) -> Option<SocketAddr>
where
    P: Fn(Vec<SocketAddr>) -> PFut,
    PFut: Future<Output = Option<SocketAddr>>,
{
    if addresses.is_empty() {
        return None;
    }
    tokio::time::timeout(slice, probe(addresses))
        .await
        .ok()
        .flatten()
}

/// One Server probe burst for a peer: the peer's candidates one after another, up to
/// [`MAX_CANDIDATES`] and only those that pass the peer-claimed gate, and at the same time slice
/// [`walk_ring`] of the peer's order on its public addresses ([`walk_addresses`]) as one probe;
/// `burst` 0 walks nothing and probes the candidates only (leaf BURST-1). Returns whether any probe
/// completed. The walk probe is bounded by `slice`; a candidate probe bounds itself, so the burst
/// ends within `MAX_CANDIDATES` of those bounds.
/// cancel-safe: yes — a cancelled burst only drops its pending probes.
pub(crate) async fn server_burst<P, PFut>(
    peer_key: &[u8; 32],
    candidates: &[SocketAddr],
    burst: u32,
    slice: Duration,
    probe: P,
) -> bool
where
    P: Fn(Vec<SocketAddr>) -> PFut,
    PFut: Future<Output = Option<SocketAddr>>,
{
    let listed = async {
        for candidate in candidates.iter().take(MAX_CANDIDATES) {
            if peer_claimed_probe_allowed(*candidate) && probe(vec![*candidate]).await.is_some() {
                return true;
            }
        }
        false
    };
    let walked = async {
        if burst == 0 {
            return false;
        }
        let ring = walk_ring(burst);
        let addresses = walk_addresses(candidates, peer_key, ring);
        if addresses.is_empty() {
            return false;
        }
        let probed = addresses.len();
        let found = answering_address(addresses, slice, &probe).await.is_some();
        crate::network::observe::emit(scan_line("server", ring, probed, found));
        found
    };
    let (listed, walked) = tokio::join!(listed, walked);
    listed || walked
}

/// Dials `centre`. In an attempt that scans (`ring` from this peer's [`ScanEpoch`]), the centre
/// and the slice of the peer's ordered set are probed first (as one probe bounded by
/// [`SCAN_SLICE`]) and the address on which the handshake completed is dialed; with none, the
/// centre alone is probed once more, and with none again the attempt ends with
/// [`NetworkError::Deadline`]. Outside a scanning attempt this is exactly `connect(centre)`.
/// cancel-safe: NO — the dial that follows a found address is not cancel-safe.
pub(crate) async fn scan_then_connect<T, P, PFut, C, CFut>(
    centre: SocketAddr,
    peer_key: &[u8; 32],
    ring: u32,
    probe: P,
    connect: C,
) -> Result<T, NetworkError>
where
    P: Fn(Vec<SocketAddr>) -> PFut,
    PFut: Future<Output = Option<SocketAddr>>,
    C: FnOnce(SocketAddr) -> CFut,
    CFut: Future<Output = Result<T, NetworkError>>,
{
    let mut addresses = ring_addresses(centre, peer_key, ring);
    if addresses.is_empty() {
        return connect(centre).await;
    }
    addresses.insert(0, centre);
    let probed = addresses.len();
    let mut found = answering_address(addresses, SCAN_SLICE, &probe).await;
    crate::network::observe::emit(scan_line("client", ring, probed, found.is_some()));
    if found.is_none() {
        // The one flight of the slice may reach the peer's NAT before the peer has sent, and the
        // slice ends before a retransmission (controlled network run 52142192603). The centre,
        // the address the peer itself named, gets one flight more.
        found = answering_address(vec![centre], SCAN_SLICE, &probe).await;
        crate::network::observe::emit(scan_line("client", ring, 1, found.is_some()));
    }
    match found {
        Some(address) => connect(address).await,
        None => Err(NetworkError::Deadline),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const KEY: [u8; 32] = [7; 32];

    fn public(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), port)
    }

    #[test]
    fn a_slice_is_the_next_ports_of_the_peers_order_on_the_peers_address() {
        let order = ports::order(&KEY);
        let first = ring_addresses(public(40_000), &KEY, 1);
        let expected: Vec<SocketAddr> = order[..SCAN_PORTS_PER_ATTEMPT]
            .iter()
            .map(|&port| public(port))
            .collect();
        assert_eq!(first, expected);
        let second = ring_addresses(public(40_000), &KEY, 2);
        assert_eq!(second[0], public(order[SCAN_PORTS_PER_ATTEMPT]));
        // Another peer key is another order.
        assert_ne!(ring_addresses(public(40_000), &[9; 32], 1), first);
    }

    #[test]
    fn first_answered_epoch_is_scoped_to_each_composed_identity() {
        let left = ScanEpoch::new();
        let right = ScanEpoch::new();
        assert_eq!(left.ring(9), 1);
        assert_eq!(right.ring(40), 1);
        assert_eq!(left.ring(10), 2);
        assert_eq!(right.ring(41), 2);
        assert_eq!(left.ring(14), 6);
    }

    #[test]
    fn the_slices_of_all_attempts_tile_the_set_without_overlap() {
        let mut seen = std::collections::BTreeSet::new();
        for epoch in 1..=SCAN_RINGS {
            for address in ring_addresses(public(40_000), &KEY, epoch) {
                assert!(seen.insert(address.port()), "port probed twice: {address}");
            }
        }
        let whole: std::collections::BTreeSet<u16> = ports::PORTS.iter().copied().collect();
        assert_eq!(
            seen, whole,
            "after the last slice every port of the set was probed once"
        );
    }

    #[test]
    fn the_port_of_the_centre_is_not_probed_a_second_time() {
        let order = ports::order(&KEY);
        let centre = public(order[3]);
        let slice = ring_addresses(centre, &KEY, 1);
        assert_eq!(slice.len(), SCAN_PORTS_PER_ATTEMPT - 1);
        assert!(!slice.contains(&centre));
    }

    #[test]
    fn nothing_is_scanned_outside_the_scanning_attempts_or_on_a_non_public_address() {
        assert!(ring_addresses(public(40_000), &KEY, 0).is_empty());
        assert!(ring_addresses(public(40_000), &KEY, SCAN_RINGS + 1).is_empty());
        for text in [
            "10.0.0.5",
            "192.168.1.9",
            "172.16.3.4",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.7.7",
            "100.127.255.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let centre = SocketAddr::new(text.parse().unwrap(), 40_000);
            assert!(ring_addresses(centre, &KEY, 1).is_empty(), "{text}");
        }
        let v6 = SocketAddr::new("2001:db8::1".parse().unwrap(), 40_000);
        assert!(ring_addresses(v6, &KEY, 1).is_empty());
        assert!(ring_addresses(SocketAddr::new(public(1).ip(), 0), &KEY, 1).is_empty());
        let mapped = SocketAddr::new("::ffff:203.0.113.7".parse().unwrap(), 40_000);
        assert_eq!(
            ring_addresses(mapped, &KEY, 1).len(),
            SCAN_PORTS_PER_ATTEMPT
        );
        let outside = SocketAddr::new("100.128.0.1".parse().unwrap(), 40_000);
        assert_eq!(
            ring_addresses(outside, &KEY, 1).len(),
            SCAN_PORTS_PER_ATTEMPT
        );
    }

    #[test]
    fn the_trace_line_carries_counts_and_a_verdict_only() {
        assert_eq!(
            scan_line("client", 3, 21, false),
            "shaar: client punch scan ring=3 probed=21 found=no"
        );
        assert_eq!(
            scan_line("server", 1, 40, true),
            "shaar: server punch scan ring=1 probed=40 found=yes"
        );
    }

    fn at(host: &str, port: u16) -> SocketAddr {
        SocketAddr::new(host.parse().unwrap(), port)
    }

    // Ports below the set (it starts at 30000), so a candidate never collides with a walked port.
    const OFF_SET: u16 = 20_001;

    #[test]
    fn the_burst_number_turns_the_slices_round_and_round() {
        let rings: Vec<u32> = (1..=7).map(walk_ring).collect();
        assert_eq!(rings, [1, 2, 3, 4, 5, 1, 2]);
        assert_eq!(walk_ring(0), 1);
        assert!((1..=SCAN_RINGS).contains(&walk_ring(u32::MAX)));
    }

    #[test]
    fn a_walk_covers_the_slice_on_the_first_two_public_hosts_of_the_candidates() {
        let candidates = [
            at("192.168.1.5", OFF_SET),
            at("203.0.113.7", OFF_SET + 1),
            at("203.0.113.7", OFF_SET + 2),
            at("198.51.100.9", OFF_SET + 3),
            at("192.0.2.77", OFF_SET + 4),
        ];
        let order = ports::order(&KEY);
        let slice = &order[..SCAN_PORTS_PER_ATTEMPT];
        let expected: Vec<SocketAddr> = ["203.0.113.7", "198.51.100.9"]
            .iter()
            .flat_map(|host| slice.iter().map(move |&port| at(host, port)))
            .collect();
        assert_eq!(walk_addresses(&candidates, &KEY, 1), expected);
    }

    #[test]
    fn a_walk_leaves_out_the_ports_of_the_candidates_and_other_slices_are_other_ports() {
        let order = ports::order(&KEY);
        let candidates = [at("203.0.113.7", order[2])];
        let first = walk_addresses(&candidates, &KEY, 1);
        assert_eq!(first.len(), SCAN_PORTS_PER_ATTEMPT - 1);
        assert!(!first.contains(&candidates[0]));
        let second = walk_addresses(&candidates, &KEY, 2);
        assert_eq!(second[0], at("203.0.113.7", order[SCAN_PORTS_PER_ATTEMPT]));
    }

    #[test]
    fn nothing_is_walked_without_a_public_candidate_or_outside_the_slices() {
        let private = [at("192.168.1.5", OFF_SET), at("10.0.0.2", OFF_SET + 1)];
        assert!(walk_addresses(&private, &KEY, 1).is_empty());
        assert!(walk_addresses(&[], &KEY, 1).is_empty());
        assert!(walk_addresses(&[at("203.0.113.7", OFF_SET)], &KEY, SCAN_RINGS + 1).is_empty());
    }

    /// A probe that completes on the first of `addresses` that is `wanted`.
    fn completing_on(
        wanted: u16,
    ) -> impl Fn(Vec<SocketAddr>) -> std::future::Ready<Option<SocketAddr>> {
        move |addresses| {
            std::future::ready(
                addresses
                    .into_iter()
                    .find(|address| address.port() == wanted),
            )
        }
    }

    /// Leaf BURST-2: a slice is ONE call of the probe with every address of the slice, and the
    /// address the probe names is the answer.
    #[tokio::test(start_paused = true)]
    async fn a_slice_is_one_probe_that_names_the_address_that_answered() {
        let wanted = at("203.0.113.7", 31_000);
        let slice = vec![at("203.0.113.7", 30_999), wanted, at("203.0.113.7", 31_001)];
        let calls = std::sync::Mutex::new(Vec::new());
        let found = answering_address(slice.clone(), SCAN_SLICE, &|addresses: Vec<SocketAddr>| {
            calls.lock().unwrap().push(addresses.clone());
            async move { addresses.into_iter().find(|address| *address == wanted) }
        })
        .await;
        assert_eq!(found, Some(wanted));
        assert_eq!(
            *calls.lock().unwrap(),
            [slice],
            "one call carried the whole slice"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_probe_ends_at_its_bound_with_no_address_and_an_empty_slice_is_not_probed() {
        let started = tokio::time::Instant::now();
        let found = answering_address(
            vec![at("203.0.113.7", 31_000), at("203.0.113.7", 31_001)],
            SCAN_SLICE,
            &|_| std::future::pending::<Option<SocketAddr>>(),
        )
        .await;
        assert_eq!(found, None);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= SCAN_SLICE && elapsed < SCAN_SLICE * 2,
            "{elapsed:?}"
        );
        let probed = AtomicUsize::new(0);
        let none = answering_address(Vec::new(), SCAN_SLICE, &|_| {
            probed.fetch_add(1, Ordering::SeqCst);
            async { Some(public(1)) }
        })
        .await;
        assert_eq!(none, None);
        assert_eq!(probed.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_walks_the_slice_as_one_probe_while_the_candidates_are_tried_one_by_one() {
        let walked_port = ports::order(&KEY)[3];
        let seen = std::sync::Mutex::new(Vec::new());
        let completed = server_burst(
            &KEY,
            &[at("203.0.113.7", OFF_SET), at("198.51.100.9", OFF_SET + 1)],
            1,
            SCAN_SLICE,
            |addresses: Vec<SocketAddr>| {
                seen.lock().unwrap().push(addresses.clone());
                async move {
                    addresses
                        .into_iter()
                        .find(|address| address.port() == walked_port)
                }
            },
        )
        .await;
        assert!(completed, "a walked port answered");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3, "two candidates and one walk probe");
        for candidate in [at("203.0.113.7", OFF_SET), at("198.51.100.9", OFF_SET + 1)] {
            assert!(
                seen.contains(&vec![candidate]),
                "candidate probed: {candidate}"
            );
        }
        let walk = seen
            .iter()
            .find(|call| call.len() > 1)
            .expect("a walk probe");
        assert_eq!(walk.len(), 2 * SCAN_PORTS_PER_ATTEMPT);
    }

    /// Leaf BURST-1: burst number 0 is the burst without a walk, the candidates are still probed.
    #[tokio::test(start_paused = true)]
    async fn burst_zero_probes_the_candidates_and_walks_nothing() {
        let seen = std::sync::Mutex::new(Vec::new());
        let completed = server_burst(
            &KEY,
            &[at("203.0.113.7", OFF_SET), at("198.51.100.9", OFF_SET + 1)],
            0,
            SCAN_SLICE,
            |addresses: Vec<SocketAddr>| {
                seen.lock().unwrap().push(addresses);
                async { None }
            },
        )
        .await;
        assert!(!completed);
        assert_eq!(
            *seen.lock().unwrap(),
            [
                vec![at("203.0.113.7", OFF_SET)],
                vec![at("198.51.100.9", OFF_SET + 1)]
            ]
        );
        let answering = server_burst(
            &KEY,
            &[at("203.0.113.7", OFF_SET)],
            0,
            SCAN_SLICE,
            completing_on(OFF_SET),
        )
        .await;
        assert!(answering, "the listed candidate answered without a walk");
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_that_hears_nothing_is_bounded_and_one_candidate_alone_still_counts() {
        let started = tokio::time::Instant::now();
        let none = server_burst(
            &KEY,
            &[at("203.0.113.7", OFF_SET)],
            2,
            SCAN_SLICE,
            |_| async { None },
        )
        .await;
        assert!(!none);
        let only_candidate = server_burst(
            &KEY,
            &[at("203.0.113.7", OFF_SET), at("192.168.1.5", OFF_SET + 1)],
            3,
            SCAN_SLICE,
            completing_on(OFF_SET),
        )
        .await;
        assert!(only_candidate, "the listed candidate answered");
        assert!(started.elapsed() < SCAN_SLICE * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_never_probes_a_special_range_candidate_nor_walks_a_private_host() {
        let seen = std::sync::Mutex::new(Vec::new());
        let completed = server_burst(
            &KEY,
            &[at("169.254.1.1", OFF_SET), at("192.168.1.5", OFF_SET + 1)],
            1,
            SCAN_SLICE,
            |addresses: Vec<SocketAddr>| {
                seen.lock().unwrap().push(addresses);
                async { None }
            },
        )
        .await;
        assert!(!completed);
        // Only the private candidate itself was probed: the link-local one is gated out and a
        // private host is never walked.
        assert_eq!(
            *seen.lock().unwrap(),
            [vec![at("192.168.1.5", OFF_SET + 1)]]
        );
    }

    #[tokio::test]
    async fn outside_a_scanning_attempt_the_centre_is_dialed_without_any_probe() {
        let probes = AtomicUsize::new(0);
        let dialed = scan_then_connect(
            public(40_000),
            &KEY,
            SCAN_RINGS + 1,
            |_| {
                probes.fetch_add(1, Ordering::SeqCst);
                async { None }
            },
            |address| async move { Ok::<_, NetworkError>(address) },
        )
        .await;
        assert_eq!(dialed.unwrap(), public(40_000));
        assert_eq!(probes.load(Ordering::SeqCst), 0);
    }

    /// Leaf BURST-2: the centre and the slice go to the probe in ONE call, centre first.
    #[tokio::test]
    async fn the_address_whose_probe_completes_is_the_one_that_is_dialed() {
        let probes = std::sync::Mutex::new(Vec::new());
        let real = public(ports::order(&KEY)[7]);
        let dialed = scan_then_connect(
            public(40_000),
            &KEY,
            1,
            |addresses: Vec<SocketAddr>| {
                probes.lock().unwrap().push(addresses.clone());
                async move { addresses.into_iter().find(|address| *address == real) }
            },
            |address| async move { Ok::<_, NetworkError>(address) },
        )
        .await;
        assert_eq!(dialed.unwrap(), real);
        let probes = probes.lock().unwrap();
        assert_eq!(probes.len(), 1, "one probe for the whole slice");
        assert_eq!(probes[0].len(), SCAN_PORTS_PER_ATTEMPT + 1);
        assert_eq!(probes[0][0], public(40_000));
    }

    #[tokio::test]
    async fn a_centre_that_answers_is_dialed_in_the_scanning_attempt_too() {
        let dialed = scan_then_connect(
            public(40_000),
            &KEY,
            1,
            |addresses: Vec<SocketAddr>| async move {
                addresses
                    .into_iter()
                    .find(|address| *address == public(40_000))
            },
            |address| async move { Ok::<_, NetworkError>(address) },
        )
        .await;
        assert_eq!(dialed.unwrap(), public(40_000));
    }

    #[tokio::test]
    async fn a_scan_that_finds_nothing_ends_typed_after_two_slices_and_never_dials() {
        let started = tokio::time::Instant::now();
        let dialed: Result<SocketAddr, NetworkError> = scan_then_connect(
            public(40_000),
            &KEY,
            1,
            |_| std::future::pending::<Option<SocketAddr>>(),
            |_| async { panic!("no address was found: nothing may be dialed") },
        )
        .await;
        assert!(matches!(dialed, Err(NetworkError::Deadline)));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= SCAN_SLICE * 2 && elapsed < SCAN_SLICE * 10,
            "{elapsed:?}"
        );
    }

    /// The peer's NAT was still closed for the flight of the slice: the second flight to the
    /// centre finds it open.
    #[tokio::test]
    async fn a_centre_that_misses_the_slice_is_probed_once_more_alone_and_dialed() {
        let probes = std::sync::Mutex::new(Vec::new());
        let dialed = scan_then_connect(
            public(40_000),
            &KEY,
            1,
            |addresses: Vec<SocketAddr>| {
                let mut probes = probes.lock().unwrap();
                probes.push(addresses.len());
                let open = probes.len() == 2;
                async move { open.then(|| addresses[0]) }
            },
            |address| async move { Ok::<_, NetworkError>(address) },
        )
        .await;
        assert_eq!(dialed.unwrap(), public(40_000));
        assert_eq!(*probes.lock().unwrap(), [SCAN_PORTS_PER_ATTEMPT + 1, 1]);
    }

    #[tokio::test]
    async fn a_failed_dial_of_the_found_address_is_reported_as_it_is() {
        let dialed: Result<SocketAddr, NetworkError> = scan_then_connect(
            public(40_000),
            &KEY,
            2,
            |addresses: Vec<SocketAddr>| async move { addresses.first().copied() },
            |_| async { Err(NetworkError::Closed) },
        )
        .await;
        assert!(matches!(dialed, Err(NetworkError::Closed)));
    }
}
