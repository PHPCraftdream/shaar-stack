#![forbid(unsafe_code)]
//! Ingress admission through the real socket poll. An undrained channel is a stalled driver.

use super::*;

const PEER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 9);

/// Payload and segment stride of one received group.
type Group = (Vec<u8>, usize);

#[derive(Debug)]
struct Sink;

impl UdpSender for Sink {
    fn poll_send(
        self: Pin<&mut Self>,
        _: &udp::Transmit<'_>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
struct Feed(VecDeque<Group>);

impl AsyncUdpSocket for Feed {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(Sink)
    }

    fn poll_recv(
        &mut self,
        _: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut filled = 0;
        for (buf, meta) in bufs.iter_mut().zip(meta) {
            let Some((bytes, stride)) = self.0.pop_front() else {
                break;
            };
            buf[..bytes.len()].copy_from_slice(&bytes);
            meta.addr = PEER;
            meta.len = bytes.len();
            meta.stride = stride;
            filled += 1;
        }
        if filled == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(filled))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(PEER)
    }
}

struct Ingress {
    state: RecvState,
    endpoint: proto::Endpoint,
    events: mpsc::UnboundedReceiver<ConnectionEvent>,
    cid: Vec<u8>,
}

impl Ingress {
    /// One connection whose local CID routes the fed datagrams to `events`.
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        // The receive buffer has the size of the largest payload; the groups go up to 60_000.
        let mut limits = EndpointConfig::default();
        limits.max_udp_payload_size(65_527).unwrap();
        let mut endpoint = proto::Endpoint::new(Arc::new(limits), None, false);
        let now = Instant::now();
        let (handle, mut connection) = endpoint.connect(now, config, PEER, "localhost").unwrap();
        let mut initial = Vec::new();
        connection
            .poll_transmit(now, NonZeroUsize::MIN, &mut initial)
            .unwrap();
        // Long header: flags, version, DCID, then our source CID, each CID length-prefixed.
        let at = 6 + usize::from(initial[5]);
        let cid = initial[at + 1..at + 1 + usize::from(initial[at])].to_vec();
        assert!(!cid.is_empty());
        let mut state = RecvState::new(mpsc::unbounded_channel().0, NonZeroUsize::MIN, &endpoint);
        let (sender, events) = mpsc::unbounded_channel();
        state
            .connections
            .senders
            .insert(handle, ConnectionSender::new(sender));
        Self {
            state,
            endpoint,
            events,
            cid,
        }
    }

    /// A short-header datagram for the connection.
    fn datagram(&self, len: usize, marker: u8) -> Vec<u8> {
        let mut bytes = vec![marker; len];
        bytes[0] = 0x40;
        bytes[1..1 + self.cid.len()].copy_from_slice(&self.cid);
        bytes
    }

    fn receive(&mut self, groups: Vec<Group>) {
        let mut socket = Feed(groups.into());
        let mut sender: Pin<Box<dyn UdpSender>> = Box::pin(Sink);
        let mut cx = Context::from_waker(Waker::noop());
        // As the driver does: every poll is one cycle of the work limiter.
        loop {
            self.state.recv_limiter.start_cycle(Instant::now);
            let progress = self.state.poll_socket(
                &mut cx,
                &mut self.endpoint,
                &mut socket,
                &mut sender,
                &crate::TokioRuntime,
                Instant::now(),
            );
            self.state.recv_limiter.finish_cycle(Instant::now);
            if !progress.unwrap().keep_going {
                break;
            }
        }
        assert!(socket.0.is_empty());
    }

    fn receive_single(&mut self, count: usize, len: usize) {
        let groups = (0..count).map(|_| (self.datagram(len, 7), len)).collect();
        self.receive(groups);
    }

    fn drain(&mut self) -> Vec<Queued<proto::ConnectionEvent>> {
        std::iter::from_fn(|| self.events.try_recv().ok())
            .map(|event| match event {
                ConnectionEvent::Datagram(queued) => queued,
                other => panic!("unexpected event: {other:?}"),
            })
            .collect()
    }

    fn assert_held(&self, bytes: usize) {
        let budget = &self.state.datagram_memory;
        let free = DATAGRAM_MEMORY_LIMIT - bytes;
        assert!(budget.reserve(free + 1).is_none(), "less than {bytes} held");
        if free > 0 {
            assert!(budget.reserve(free).is_some(), "more than {bytes} held");
        }
    }
}

#[test]
fn stalled_driver_flood_stays_inside_both_bounds_and_recovers() {
    let mut ingress = Ingress::new();
    // Small datagrams meet the count bound, large ones the memory bound first.
    for (len, admitted) in [
        (100, DATAGRAM_QUEUE_LIMIT),
        (60_000, DATAGRAM_MEMORY_LIMIT / 60_000),
    ] {
        ingress.receive_single(admitted + 8, len);
        assert_eq!(ingress.events.len(), admitted);
        ingress.assert_held(admitted * len);
        drop(ingress.drain());
        ingress.assert_held(0);
        ingress.receive_single(1, len);
        assert_eq!(ingress.drain().len(), 1);
        ingress.assert_held(0);
    }
}

#[test]
fn refused_group_does_not_damage_the_next_one() {
    let mut ingress = Ingress::new();
    let filled = DATAGRAM_MEMORY_LIMIT - 3_000;
    let _filled = ingress.state.datagram_memory.reserve(filled).unwrap();
    let first = ingress.datagram(1_000, 1);
    let refused = [ingress.datagram(1_250, 2), ingress.datagram(1_250, 3)].concat();
    let next = [ingress.datagram(500, 4), ingress.datagram(500, 5)];
    ingress.receive(vec![
        (first.clone(), 1_000),
        (refused, 1_250),
        (next.concat(), 500),
    ]);
    let queued = ingress.drain();
    ingress.assert_held(filled + 2_000);
    let received: Vec<_> = queued
        .into_iter()
        .map(|queued| queued.event.driver_test_datagram())
        .collect();
    let [left, right] = next;
    assert_eq!(received, [first, left, right]);
}

#[test]
fn coalesced_group_is_charged_once() {
    let mut ingress = Ingress::new();
    let group = [1, 2, 3].map(|marker| ingress.datagram(1_200, marker));
    ingress.receive(vec![(group.concat(), 1_200)]);
    let mut queued = ingress.drain();
    assert_eq!(queued.len(), 3);
    ingress.assert_held(3_600);
    queued.truncate(1);
    ingress.assert_held(3_600);
    drop(queued);
    ingress.assert_held(0);
}

#[test]
fn queued_slice_is_backed_by_its_own_allocation() {
    let mut ingress = Ingress::new();
    ingress.receive_single(2, 1_200);
    let mut received: Vec<_> = ingress
        .drain()
        .into_iter()
        .map(|queued| queued.event.driver_test_datagram())
        .collect();
    assert_eq!(received.len(), 2);
    received.truncate(1);
    // The sole owner of a larger block could reclaim room behind the slice.
    assert!(!received[0].try_reclaim(1), "the slice pins a larger block");
}
