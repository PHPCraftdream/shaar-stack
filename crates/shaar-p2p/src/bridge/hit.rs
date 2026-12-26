//! Caller-owned Iroh custom transport over one hit socket (leaf BDAY-2a).
//!
//! After a birthday-trial hit a UDP socket has a NAT mapping toward one peer endpoint. This
//! transport lets an Iroh endpoint carry its QUIC packets over that very socket: the packets that
//! arrive on it from the hit peer go to QUIC, the packets of QUIC for the hit peer leave through it,
//! so the mapping that the hit created is the one QUIC uses. Nothing else gets in or out: another
//! source is dropped, and so is whatever the caller's `reject` names (the trial's own datagrams).
//! A transport with no socket attached sends nothing and receives nothing; the socket is attached
//! later through the [`HitHandle`] and is released when the endpoint closes.

use std::{
    fmt, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh_base::CustomAddr;
use n0_watcher::Watchable;
use tokio::{io::ReadBuf, net::UdpSocket};

/// Transport id of [`HitTransport`] in a [`CustomAddr`] (the signaling bridge has `...0001`).
pub const HIT_TRANSPORT_ID: u64 = 0x5348_4141_5200_0002;
/// Bytes of the address data: an IPv4 address and a big-endian port.
const ADDR_LEN: usize = 6;
/// Datagrams one `poll_recv` call may read before it yields.
const READ_BUDGET: usize = 64;

/// Whether a receive error reads as one more datagram lost (`true`) or as a socket that is closed
/// (`false`): only a broken connection ends the loop, everything else counts a lost datagram.
fn receive_lost(error: &io::Error, dropped: &AtomicU64) -> bool {
    const BROKEN: &[i32] = if cfg!(windows) {
        &[10038, 10058, 6]
    } else if cfg!(unix) {
        &[9]
    } else {
        &[]
    };
    if matches!(
        error.kind(),
        io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe
    ) || error
        .raw_os_error()
        .is_some_and(|code| BROKEN.contains(&code))
    {
        return false;
    }
    dropped.fetch_add(1, Ordering::Relaxed);
    true
}

/// Whether a received datagram must never reach QUIC (the caller names its own control traffic).
pub type Reject = fn(&[u8]) -> bool;

/// The custom address of a hit peer's endpoint.
pub fn hit_custom_addr(endpoint: SocketAddrV4) -> CustomAddr {
    let mut bytes = [0_u8; ADDR_LEN];
    bytes[..4].copy_from_slice(&endpoint.ip().octets());
    bytes[4..].copy_from_slice(&endpoint.port().to_be_bytes());
    CustomAddr::from_parts(HIT_TRANSPORT_ID, &bytes)
}

/// The endpoint a hit custom address names; `None` for any other transport or a wrong length.
pub fn hit_endpoint(addr: &CustomAddr) -> Option<SocketAddrV4> {
    let data = addr.data();
    if addr.id() != HIT_TRANSPORT_ID || data.len() != ADDR_LEN {
        return None;
    }
    Some(SocketAddrV4::new(
        Ipv4Addr::new(data[0], data[1], data[2], data[3]),
        u16::from_be_bytes([data[4], data[5]]),
    ))
}

struct Attached {
    socket: Arc<UdpSocket>,
    peer: SocketAddrV4,
    local: CustomAddr,
    reject: Reject,
}

/// Most distinct foreign sources told apart; a larger number reads as this one.
const MAX_FOREIGN_SOURCES: usize = 4;

/// The first few distinct sources of foreign datagrams, in a fixed array: only their number is read.
#[derive(Default)]
struct ForeignSources {
    seen: [Option<SocketAddr>; MAX_FOREIGN_SOURCES],
}

impl ForeignSources {
    fn note(&mut self, from: SocketAddr) {
        for slot in &mut self.seen {
            match slot {
                Some(seen) if *seen == from => return,
                Some(_) => {}
                None => {
                    *slot = Some(from);
                    return;
                }
            }
        }
    }

    fn count(&self) -> u8 {
        self.seen.iter().flatten().fold(0, |count, _| count + 1)
    }
}

/// Whether the transport may take the source of a QUIC client's first datagram as its peer (leaf
/// HANDOVER-2): once, and only before the hit peer has spoken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Follow {
    #[default]
    Off,
    Armed,
    Done,
}

/// The least size of a datagram that carries a QUIC client's Initial packet.
const MIN_INITIAL: usize = 1200;

/// Whether a datagram has the shape of a QUIC client's Initial: a long header with the fixed bit
/// and the Initial type (those bits are not header-protected), padded to the least size.
fn is_initial_shape(bytes: &[u8]) -> bool {
    bytes.len() >= MIN_INITIAL && bytes[0] & 0xF0 == 0xC0
}

#[derive(Default)]
struct State {
    attached: Option<Attached>,
    waker: Option<Waker>,
    closed: bool,
    foreign_sources: ForeignSources,
    follow: Follow,
}

struct Shared {
    state: Mutex<State>,
    local: Watchable<Vec<CustomAddr>>,
    /// Counters that only report; nothing reads one to decide anything, so relaxed is enough.
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    foreign: AtomicU64,
    /// The clock of the silence counters below.
    started: Instant,
    /// Milliseconds after `started` of the last batch handed to QUIC; `NO_RX` before the first.
    last_rx_ms: AtomicU64,
    /// The longest time between two batches handed to QUIC.
    max_gap_ms: AtomicU64,
}

/// Marks that nothing has been handed to QUIC yet.
const NO_RX: u64 = u64::MAX;

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// How long the hit path was silent (leaf SILENCE-1): over the batches of datagrams that were handed
/// to QUIC, the longest time between two of them and the time since the last one. `None` for both
/// until the first batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HitSilence {
    pub max_gap_ms: Option<u64>,
    pub silent_ms: Option<u64>,
    /// Datagrams from another source so far (leaf SILENCE-2): the count of `HitCounts::foreign`.
    pub foreign: u64,
}

/// What passed through a hit transport so far, in datagrams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HitCounts {
    /// Datagrams that QUIC sent through the hit socket.
    pub sent: u64,
    /// Datagrams from the hit peer that were handed to QUIC.
    pub received: u64,
    /// Datagrams that arrived and were kept from QUIC: another source, the caller's `reject`, a
    /// datagram too long for the buffer (seen on Windows only), or one lost to a receive error.
    pub dropped: u64,
    /// The dropped datagrams that came from another source than the hit peer and are not the
    /// caller's own: what QUIC would have been given with the right source.
    pub foreign: u64,
    /// Distinct sources of those, counted up to four (four reads as four or more).
    pub foreign_sources: u8,
    /// Whether the transport took the source of the first QUIC datagram as its peer.
    pub followed: bool,
}

impl Shared {
    /// The state lock is never held across a poll of a socket or an await.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Notes that a batch was handed to QUIC now: the clock is read once per batch.
    fn note_rx(&self) {
        let now = millis(self.started.elapsed());
        let before = self.last_rx_ms.swap(now, Ordering::Relaxed);
        if before != NO_RX {
            self.max_gap_ms
                .fetch_max(now.saturating_sub(before), Ordering::Relaxed);
        }
    }

    /// Takes `source` as the peer when following is armed and the peer has not spoken (`spoken`
    /// says that a datagram of this poll is already on its way to QUIC). Once.
    fn follow(&self, source: SocketAddrV4, spoken: bool) -> bool {
        if spoken || self.received.load(Ordering::Relaxed) != 0 {
            return false;
        }
        let mut state = self.state();
        if state.follow != Follow::Armed {
            return false;
        }
        let Some(attached) = state.attached.as_mut() else {
            return false;
        };
        attached.peer = source;
        state.follow = Follow::Done;
        true
    }
}

/// A single-bind factory of a transport with no socket until [`HitHandle::attach`] gives it one.
pub struct HitTransport {
    shared: Arc<Shared>,
    bound: Mutex<bool>,
}

/// The cloneable handle that attaches and detaches the hit socket.
#[derive(Clone)]
pub struct HitHandle {
    shared: Arc<Shared>,
}

impl fmt::Debug for HitTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HitTransport(..)")
    }
}

impl HitTransport {
    /// A transport with nothing attached and the handle that attaches to it.
    pub fn new() -> (Arc<Self>, HitHandle) {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            local: Watchable::new(Vec::new()),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            foreign: AtomicU64::new(0),
            started: Instant::now(),
            last_rx_ms: AtomicU64::new(NO_RX),
            max_gap_ms: AtomicU64::new(0),
        });
        let handle = HitHandle {
            shared: shared.clone(),
        };
        let transport = Arc::new(Self {
            shared,
            bound: Mutex::new(false),
        });
        (transport, handle)
    }
}

impl HitHandle {
    /// Attaches the hit socket: from now on the QUIC packets for `peer` leave through it, and the
    /// datagrams that arrive on it from `peer`, except those `reject` names, go to QUIC. Replaces a
    /// socket attached before. `InvalidInput` for a socket that is not IPv4, `BrokenPipe` once the
    /// endpoint has closed.
    pub fn attach(&self, socket: UdpSocket, peer: SocketAddrV4, reject: Reject) -> io::Result<()> {
        self.attach_shared(Arc::new(socket), peer, reject)
    }

    /// [`Self::attach`] for a socket that is shared (leaf RESUME-1): the NAT mapping lives in the
    /// socket, so a later endpoint can be attached over the same socket after this one is gone.
    pub fn attach_shared(
        &self,
        socket: Arc<UdpSocket>,
        peer: SocketAddrV4,
        reject: Reject,
    ) -> io::Result<()> {
        let SocketAddr::V4(local) = socket.local_addr()? else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let local = hit_custom_addr(local);
        let waker = {
            let mut state = self.shared.state();
            if state.closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            state.attached = Some(Attached {
                socket,
                peer,
                local: local.clone(),
                reject,
            });
            state.waker.take()
        };
        let _ = self.shared.local.set(vec![local]);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }

    /// The attached socket, shared: what a resume keeps when the endpoint ends (leaf RESUME-1).
    pub fn socket(&self) -> Option<Arc<UdpSocket>> {
        self.shared
            .state()
            .attached
            .as_ref()
            .map(|attached| attached.socket.clone())
    }

    /// Releases the attached socket, if any.
    pub fn detach(&self) {
        let waker = {
            let mut state = self.shared.state();
            state.attached = None;
            state.waker.take()
        };
        let _ = self.shared.local.set(Vec::new());
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Whether a socket is attached now.
    pub fn is_attached(&self) -> bool {
        self.shared.state().attached.is_some()
    }

    /// Lets the transport take, once, the source of the first datagram that has the shape of a QUIC
    /// client's Initial as its peer, while nothing has come from the hit peer (leaf HANDOVER-2).
    /// Only the side that accepts the handshake arms it.
    pub fn follow_first_source(&self) {
        let mut state = self.shared.state();
        if state.follow == Follow::Off {
            state.follow = Follow::Armed;
        }
    }

    /// The peer the transport serves now: the hit peer, or the source that it followed; `None`
    /// without a socket.
    pub fn peer(&self) -> Option<SocketAddrV4> {
        self.shared
            .state()
            .attached
            .as_ref()
            .map(|attached| attached.peer)
    }

    /// How long the path was silent (leaf SILENCE-1); both `None` before the first datagram that
    /// went to QUIC.
    pub fn silence(&self) -> HitSilence {
        let last = self.shared.last_rx_ms.load(Ordering::Relaxed);
        let foreign = self.shared.foreign.load(Ordering::Relaxed);
        if last == NO_RX {
            return HitSilence {
                foreign,
                ..HitSilence::default()
            };
        }
        HitSilence {
            max_gap_ms: Some(self.shared.max_gap_ms.load(Ordering::Relaxed)),
            silent_ms: Some(millis(self.shared.started.elapsed()).saturating_sub(last)),
            foreign,
        }
    }

    /// The datagrams that passed so far; the counts are not reset by a detach.
    pub fn counts(&self) -> HitCounts {
        let state = self.shared.state();
        HitCounts {
            sent: self.shared.sent.load(Ordering::Relaxed),
            received: self.shared.received.load(Ordering::Relaxed),
            dropped: self.shared.dropped.load(Ordering::Relaxed),
            foreign: self.shared.foreign.load(Ordering::Relaxed),
            foreign_sources: state.foreign_sources.count(),
            followed: state.follow == Follow::Done,
        }
    }
}

impl CustomTransport for HitTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let mut bound = self
            .bound
            .lock()
            .map_err(|_| io::Error::other("hit transport state unavailable"))?;
        if *bound {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        *bound = true;
        Ok(Box::new(Bound {
            shared: self.shared.clone(),
        }))
    }
}

struct Bound {
    shared: Arc<Shared>,
}

impl fmt::Debug for Bound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HitEndpoint(..)")
    }
}

impl Drop for Bound {
    /// Closing the endpoint releases the socket and refuses a later attach.
    fn drop(&mut self) {
        let mut state = self.shared.state();
        state.closed = true;
        state.attached = None;
        state.waker = None;
    }
}

impl CustomEndpoint for Bound {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.shared.local.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(Sender(self.shared.clone()))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty()
            || bufs.len() != metas.len()
            || bufs.len() != infos.len()
            || bufs.len() > noq_udp::BATCH_SIZE
        {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let (socket, mut peer, local, reject) = {
            let mut state = self.shared.state();
            // Whatever happens below, a later attach or detach wakes this task.
            state.waker = Some(cx.waker().clone());
            match &state.attached {
                Some(attached) => (
                    attached.socket.clone(),
                    attached.peer,
                    attached.local.clone(),
                    attached.reject,
                ),
                None => return Poll::Pending,
            }
        };
        let mut count = 0;
        // Whether the socket itself said "nothing more", which is what registers the wakeup.
        let mut drained = false;
        for _ in 0..READ_BUDGET {
            if count == bufs.len() {
                break;
            }
            let mut read = ReadBuf::new(&mut bufs[count]);
            let from = match socket.poll_recv_from(cx, &mut read) {
                Poll::Pending => {
                    drained = true;
                    break;
                }
                Poll::Ready(Err(error)) if receive_lost(&error, &self.shared.dropped) => {
                    continue;
                }
                Poll::Ready(Err(error)) => {
                    if count == 0 {
                        return Poll::Ready(Err(error));
                    }
                    break;
                }
                Poll::Ready(Ok(from)) => from,
            };
            let length = read.filled().len();
            let mut from_peer = from == SocketAddr::V4(peer);
            let callers = reject(&bufs[count][..length]);
            if !from_peer
                && !callers
                && let SocketAddr::V4(source) = from
                && is_initial_shape(&bufs[count][..length])
                && self.shared.follow(source, count != 0)
            {
                peer = source;
                from_peer = true;
            }
            if !from_peer || callers {
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                if !from_peer && !callers {
                    // Rare by construction: only a datagram that was dropped already gets here.
                    self.shared.foreign.fetch_add(1, Ordering::Relaxed);
                    self.shared.state().foreign_sources.note(from);
                }
                continue;
            }
            metas[count] = noq_udp::RecvMeta::default();
            metas[count].len = length;
            metas[count].stride = length;
            infos[count] = RecvInfo::new(hit_custom_addr(peer), Some(local.clone()));
            count += 1;
        }
        if count != 0 {
            self.shared
                .received
                .fetch_add(count as u64, Ordering::Relaxed);
            self.shared.note_rx();
            return Poll::Ready(Ok(count));
        }
        if !drained {
            // The budget went to datagrams that did not count and the socket may hold more, so no
            // wakeup is registered: come back at once instead of waiting for one that never comes.
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

struct Sender(Arc<Shared>);

impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HitSender(..)")
    }
}

impl CustomSender for Sender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        let state = self.0.state();
        match (&state.attached, hit_endpoint(addr)) {
            (Some(attached), Some(endpoint)) => attached.peer == endpoint,
            _ => false,
        }
    }

    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        if transmit
            .segment_size
            .is_some_and(|size| size != transmit.contents.len())
        {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let (socket, peer) = {
            let state = self.0.state();
            match &state.attached {
                Some(attached) => (attached.socket.clone(), attached.peer),
                None => return Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            }
        };
        if hit_endpoint(dst) != Some(peer) {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        socket
            .poll_send_to(cx, transmit.contents, SocketAddr::V4(peer))
            .map(|sent| {
                sent.map(|_| {
                    self.0.sent.fetch_add(1, Ordering::Relaxed);
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn receive_lost_counts_losses_not_closes() {
        let dropped = AtomicU64::new(0);
        for _ in 0..=READ_BUDGET {
            let error = io::Error::from_raw_os_error(10052);
            assert!(receive_lost(&error, &dropped));
        }
        assert_eq!(dropped.load(Ordering::Relaxed), READ_BUDGET as u64 + 1);
        for kind in [ErrorKind::ConnectionReset, ErrorKind::ConnectionRefused] {
            let error = io::Error::from(kind);
            assert!(receive_lost(&error, &dropped));
        }
        assert_eq!(dropped.load(Ordering::Relaxed), READ_BUDGET as u64 + 3);
        let closed: [io::Error; 3] = [
            io::Error::new(ErrorKind::NotConnected, "not connected"),
            io::Error::new(ErrorKind::BrokenPipe, "broken pipe"),
            if cfg!(windows) {
                io::Error::from_raw_os_error(10038)
            } else {
                io::Error::from_raw_os_error(9)
            },
        ];
        for error in &closed {
            assert!(!receive_lost(error, &dropped));
        }
        assert_eq!(dropped.load(Ordering::Relaxed), READ_BUDGET as u64 + 3);
    }
}
