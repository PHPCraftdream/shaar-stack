#![forbid(unsafe_code)]

use super::*;
use crate::identity::PeerKey;
use crate::network::{
    FailureKind,
    signaling::{SignaledEndpoint, bind_signaling, peer_id},
};
use shaar_p2p::CarrierHandle;
use std::{cell::Cell, future::Future, io};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::oneshot,
    task::JoinSet,
};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

struct Fixture {
    client: Endpoint,
    server: SignaledEndpoint,
    handle: CarrierHandle,
    factory: Arc<SignalingTransport>,
    tasks: JoinSet<io::Result<()>>,
    stops: [oneshot::Sender<()>; 2],
    signaling: [SocketAddr; 2],
    native: [SocketAddr; 2],
    control: Session,
    accepted_control: Session,
}

impl Fixture {
    /// cancel-safe: NO — the outer test deadline aborts retained fixture tasks.
    async fn start() -> Self {
        Self::start_with_native_blocked(false).await
    }

    /// cancel-safe: NO — fixture startup retains the existing abort-only failure boundary.
    async fn start_with_native_blocked(blocked: bool) -> Self {
        let a = Identity::generate();
        let b = Identity::generate();
        let pa = a.transport_key().public();
        let pb = b.transport_key().public();
        let mut server =
            SignaledEndpoint::bind(&b, loopback(), loopback(), &[pa], Limits::default())
                .await
                .unwrap();
        let (carrier, handle, incoming) = bind_signaling(&a, loopback(), &[pb]).unwrap();
        let (factory, pump) = SignalingTransport::attach(handle.clone(), incoming).unwrap();
        let (carrier_stop, carrier_stopped) = oneshot::channel();
        let (pump_stop, pump_stopped) = oneshot::channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(carrier.run(async {
            let _ = carrier_stopped.await;
        }));
        tasks.spawn(pump.run(async {
            let _ = pump_stopped.await;
        }));
        let signaling = [handle.local_addr().await.unwrap(), server.signaling_addr()];
        let client = Endpoint::bind_custom(
            &a,
            loopback(),
            Allowlist::new(&[PeerKey::from_iroh(pb)]).unwrap(),
            Limits::new(2).unwrap(),
            Some(factory.clone()),
        )
        .await
        .unwrap();
        let native = [client.local_addr(), server.local_addr()];
        client.native_packet_gate().set_blocked(blocked);
        let remote = peer_id(&pb).unwrap();
        handle
            .connect(remote, server.signaling_addr())
            .await
            .unwrap();
        let address = factory.peer_address(remote).unwrap();
        let (control, accepted_control) = tokio::join!(
            client.connect_custom(PeerKey::from_iroh(pb), address),
            server.accept()
        );
        let (control, accepted_control) = (control.unwrap(), accepted_control.unwrap());
        assert_eq!(client.slots.available_permits(), 1);
        Self {
            client,
            server,
            handle,
            factory,
            tasks,
            stops: [carrier_stop, pump_stop],
            signaling,
            native,
            control,
            accepted_control,
        }
    }

    /// cancel-safe: NO — the caller must retain the permit and unpublished connection.
    async fn handshake(&mut self) -> (iroh::endpoint::Connection, Session, AdmissionPermit) {
        let admission = self.client.admit().unwrap();
        let address = self
            .factory
            .peer_address(peer_id(&self.server.id()).unwrap())
            .unwrap();
        let target = EndpointAddr::from_parts(self.server.id(), [TransportAddr::Custom(address)]);
        let (connection, inbound) = tokio::join!(
            self.client.inner.connect(target, ALPN),
            self.server.accept()
        );
        let (connection, inbound) = (connection.unwrap(), inbound.unwrap());
        assert_ne!(connection.stable_id(), self.control.connection.stable_id());
        assert_ne!(
            inbound.connection.stable_id(),
            self.accepted_control.connection.stable_id()
        );
        assert_eq!(self.client.slots.available_permits(), 0);
        (connection, inbound, admission)
    }

    /// cancel-safe: yes — both futures are closure observers only.
    async fn control_is_open(&self) {
        for session in [&self.control, &self.accepted_control] {
            let closed = session.closed();
            tokio::pin!(closed);
            assert!(
                std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(closed.as_mut().poll(cx).is_pending())
                })
                .await,
                "unrelated control connection was closed"
            );
        }
    }

    /// cancel-safe: NO — only completion proves both driver joins and socket release.
    async fn close(self) {
        self.close_with_phase(&Cell::new("joined fixture close"))
            .await;
    }

    /// cancel-safe: NO — phase observations do not replace either join boundary.
    async fn close_with_phase(self, phase: &Cell<&'static str>) {
        let started = std::time::Instant::now();
        let Self {
            client,
            server,
            handle,
            factory,
            mut tasks,
            stops,
            signaling,
            native,
            control,
            accepted_control,
        } = self;
        let client_done = Cell::new(false);
        let server_done = Cell::new(false);
        phase.set("joining native owners: neither complete");
        let (_, server_closed) = tokio::join!(
            async {
                client.close().await;
                client_done.set(true);
                phase.set(if server_done.get() {
                    "both native owners joined"
                } else {
                    "client native joined; server owner pending"
                });
                eprintln!("client native joined after {:?}", started.elapsed());
            },
            async {
                let result = server.close().await;
                server_done.set(true);
                phase.set(if client_done.get() {
                    "both native owners joined"
                } else {
                    "server owner joined; client native pending"
                });
                eprintln!(
                    "server owner joined after {:?}: {result:?}",
                    started.elapsed()
                );
                result
            }
        );
        server_closed.unwrap();
        phase.set("joining client carrier and pump: neither observed");
        for stop in stops {
            let _ = stop.send(());
        }
        let mut joined = 0;
        while let Some(result) = tasks.join_next().await {
            result.unwrap().unwrap();
            joined += 1;
            phase.set(if joined == 1 {
                "one client driver joined; other pending"
            } else {
                "both client drivers joined"
            });
            eprintln!(
                "client driver {joined}/2 joined after {:?}",
                started.elapsed()
            );
        }
        assert_eq!(joined, 2);
        phase.set("observe closed signaling handles");
        assert!(handle.local_addr().await.is_err());
        assert!(
            factory
                .peer_address(peer_id(&control.peer_id().to_iroh()).unwrap())
                .is_err()
        );
        phase.set("rebind joined native UDP sockets");
        for address in native {
            let _rebound = UdpSocket::bind(address).await.unwrap();
        }
        phase.set("rebind joined signaling TCP sockets");
        for address in signaling {
            let _rebound = TcpListener::bind(address).await.unwrap();
        }
        drop((control, accepted_control, factory, handle));
        phase.set("fixture close complete");
    }
}

/// cancel-safe: NO — terminal test deadline; cancellation is an explicit test branch.
async fn failed_finalization(cancel: bool) {
    use tracing_subscriber::{Layer, layer::SubscriberExt};
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_test_writer()
            .without_time()
            .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
                metadata.is_span()
                    || metadata.fields().field("close_deadline").is_some()
                    || metadata.fields().field("close_timer_expired").is_some()
                    || metadata.fields().field("shutdown_barrier").is_some()
                    || (metadata.target().starts_with("noq")
                        && *metadata.level() <= tracing::Level::WARN)
            })),
    );
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let phase = Cell::new("fixture startup");
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut fixture = Fixture::start().await;
        phase.set("second authenticated custom handshake");
        let (connection, inbound, admission) = fixture.handshake().await;
        // This address did not exist during either handshake or peer resolution.
        let blackhole = UdpSocket::bind(loopback()).await.unwrap();
        let address = blackhole.local_addr().unwrap();
        phase.set("post-handshake native validation witness");
        let mut finish = Box::pin(async {
            tokio::time::timeout(HANDSHAKE_TIMEOUT, fixture.client.finish_connect(
                connection, admission, fixture.server.id(), IncomingAddr::Ip(address),
            )).await.map_err(|_| NetworkError::Deadline)?
        });
        let mut bytes = [0; 2048];
        tokio::select! {
            result = &mut finish => panic!("native finalization ended before validation witness: {result:?}"),
            packet = blackhole.recv_from(&mut bytes) => {
                let (length, source) = packet.unwrap();
                assert!(length > 0);
                assert_eq!(source, fixture.client.local_addr());
            }
        }
        assert_eq!(fixture.client.slots.available_permits(), 0);
        if cancel {
            phase.set("cancel after validation witness");
            drop(finish);
        } else {
            phase.set("typed native validation failure");
            let result = finish.as_mut().await;
            eprintln!("native finalization result: {result:?}");
            assert!(matches!(result, Err(NetworkError::Deadline))
                || matches!(result, Err(NetworkError::NativePath { kind: FailureKind::Unreachable })),
                "unexpected finalization: {result:?}");
            drop(finish);
        }
        assert_eq!(fixture.client.slots.available_permits(), 1);
        phase.set("unpublished new inbound closes without manual close");
        assert!(matches!(inbound.closed().await, NetworkError::Closed));
        fixture.control_is_open().await;
        phase.set("joined owners and socket rebind with handles retained");
        fixture.close_with_phase(&phase).await;
        drop(inbound);
    }).await.unwrap_or_else(|error| panic!("native finalization deadline: {error}; phase={}", phase.get()));
}

#[tokio::test(flavor = "current_thread")]
async fn unreachable_native_finalization_closes_only_the_unpublished_connection() {
    failed_finalization(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_native_finalization_closes_only_the_unpublished_connection() {
    failed_finalization(true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn reachable_native_finalization_publishes_session_and_holds_its_slot() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut fixture = Fixture::start().await;
        let (connection, inbound, admission) = fixture.handshake().await;
        let address = fixture.server.local_addr();
        let session = fixture
            .client
            .finish_connect(
                connection,
                admission,
                fixture.server.id(),
                IncomingAddr::Ip(address),
            )
            .await
            .unwrap();
        assert!(session.connection.paths().iter().any(
            |path| matches!(path.remote_addr(), TransportAddr::Ip(remote) if *remote == address)
        ));
        assert_eq!(fixture.client.slots.available_permits(), 0);
        session.close();
        assert_eq!(fixture.client.slots.available_permits(), 1);
        assert!(matches!(inbound.closed().await, NetworkError::Closed));
        fixture.control_is_open().await;
        fixture.close().await;
        drop(inbound);
    })
    .await
    .expect("reachable native finalization lifecycle deadline");
}

/// The denial has arrived before the path setup starts, so no timing decides the order.
#[tokio::test(flavor = "current_thread")]
async fn a_denial_before_the_path_setup_is_the_answer_of_the_dial() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut fixture = Fixture::start().await;
        let (connection, inbound, admission) = fixture.handshake().await;
        inbound.deny();
        let _ = connection.closed().await;
        let address = fixture.server.local_addr();
        let refused = fixture
            .client
            .finish_connect(
                connection,
                admission,
                fixture.server.id(),
                IncomingAddr::Ip(address),
            )
            .await;
        assert!(
            matches!(refused, Err(NetworkError::AccessDenied)),
            "{refused:?}"
        );
        assert_eq!(fixture.client.slots.available_permits(), 1);
        fixture.control_is_open().await;
        fixture.close().await;
    })
    .await
    .expect("bounded denied finalization fixture");
}

/// The denial is observed before the readiness wait starts, so no timing decides the order.
#[tokio::test(flavor = "current_thread")]
async fn a_denial_before_native_readiness_is_the_answer_of_the_wait() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut fixture = Fixture::start().await;
        let (connection, inbound, admission) = fixture.handshake().await;
        let address = fixture.server.local_addr();
        let session = fixture
            .client
            .finish_connect(
                connection,
                admission,
                fixture.server.id(),
                IncomingAddr::Ip(address),
            )
            .await
            .expect("the session is published");
        inbound.deny();
        let _ = session.closed().await;
        assert!(matches!(
            session.native_ready().await,
            Err(NetworkError::AccessDenied)
        ));
        drop(session);
        fixture.close().await;
    })
    .await
    .expect("bounded denied readiness fixture");
}

/// cancel-safe: NO — the test explicitly drops an admitted public connect future.
async fn early_handshake(cancel: bool) {
    tokio::time::timeout(Duration::from_secs(25), async {
        let fixture = Fixture::start().await;
        // A different identity has no cached signaling route from the old control.
        let target = Identity::generate().transport_key().public();
        assert_ne!(fixture.server.id(), target);
        let blackhole = UdpSocket::bind(loopback()).await.unwrap();
        let mut bytes = [0; 2048];
        let mut attempt = Box::pin(
            fixture
                .client
                .connect(PeerKey::from_iroh(target), blackhole.local_addr().unwrap()),
        );
        tokio::select! {
            result = &mut attempt => panic!("handshake ended before observed Initial: {result:?}"),
            packet = blackhole.recv_from(&mut bytes) => {
                let (length, source) = packet.unwrap();
                assert!(length >= 1200);
                assert_eq!(source, fixture.client.local_addr());
            }
        }
        assert_eq!(fixture.client.slots.available_permits(), 0);
        if !cancel {
            assert!(matches!(
                attempt.as_mut().await,
                Err(NetworkError::Deadline)
            ));
        }
        drop(attempt);
        assert_eq!(fixture.client.slots.available_permits(), 1);
        fixture.control_is_open().await;
        fixture.close().await;
    })
    .await
    .expect("public early handshake ownership deadline");
}

#[tokio::test(flavor = "current_thread")]
async fn public_native_handshake_deadline_needs_no_inbound_progress() {
    early_handshake(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn public_native_handshake_cancel_returns_slot_after_initial() {
    early_handshake(true).await;
}

#[tokio::test]
async fn native_readiness_waits_past_a_live_control_connection_until_a_real_ip_path() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let fixture = Fixture::start_with_native_blocked(true).await;
        tokio::time::timeout(Duration::from_secs(10), fixture.control.native_lost())
            .await
            .expect("blocked Native has no eligible IP path");
        fixture.control_is_open().await;
        {
            let ready = fixture.control.native_ready();
            tokio::pin!(ready);
            assert!(
                std::future::poll_fn(|context| {
                    std::task::Poll::Ready(ready.as_mut().poll(context).is_pending())
                })
                .await,
                "a live signaling-only connection must not satisfy Native readiness"
            );
            fixture.client.native_packet_gate().set_blocked(false);
            let (added, observed) = tokio::join!(
                fixture
                    .control
                    .connection
                    .ensure_native_path(fixture.native[1]),
                tokio::time::timeout(Duration::from_secs(10), ready.as_mut()),
            );
            added.expect("actual owned Native path added");
            observed
                .expect("Native readiness observes the IP path")
                .expect("connection remains open");
            fixture.control_is_open().await;
        }
        fixture.control.connection.close(VarInt::from_u32(0), b"");
        let _ = fixture.control.closed().await;
        assert!(
            matches!(
                fixture.control.native_ready().await,
                Err(NetworkError::Closed)
            ),
            "a closed connection cannot satisfy Native readiness from retained path metadata"
        );
        fixture.close().await;
    })
    .await
    .expect("bounded real Native readiness fixture");
}

/// The configured endpoint transport (a 100 ms initial RTT) is the one the bound
/// native socket actually uses: the relayed datagram carries no peer RTT sample,
/// so the server's path RTT is still exactly the configured initial value.
#[tokio::test(flavor = "multi_thread")]
async fn bound_native_endpoint_uses_the_configured_initial_rtt() {
    let seed = |value: u16| {
        let mut bytes = [0u8; 32];
        bytes[..2].copy_from_slice(&value.to_be_bytes());
        Identity::from_seed(bytes)
    };
    let server_id = seed(0xF101);
    let client_id = seed(0xF102);
    tokio::time::timeout(Duration::from_secs(25), async {
        let server = Endpoint::bind(
            &server_id,
            loopback(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let client = Endpoint::bind(
            &client_id,
            loopback(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let relay = UdpSocket::bind(loopback()).await.unwrap();
        let mut packet = [0u8; 2048];
        let mut attempt =
            Box::pin(client.connect(PeerKey::of(&server_id), relay.local_addr().unwrap()));
        let size = tokio::select! {
            result = &mut attempt => panic!("handshake completed through the relay: {result:?}"),
            packet = relay.recv_from(&mut packet) => packet.unwrap().0,
        };
        // Forward the first datagram only: no response ever reaches the client,
        // so no RTT sample can be produced on the server side either.
        relay
            .send_to(&packet[..size], server.local_addr())
            .await
            .unwrap();
        let connection = server
            .inner
            .accept()
            .await
            .unwrap()
            .accept()
            .unwrap()
            .into_0rtt();
        assert_eq!(
            connection.rtt(iroh::endpoint::PathId::ZERO),
            Some(Duration::from_millis(100)),
        );
        drop(connection);
        drop(attempt);
        tokio::join!(server.close(), client.close());
    })
    .await
    .expect("bounded configured initial RTT fixture");
}

/// #963.1/.2 live regression: an authenticated but unlisted peer dialing the
/// native data path observes the access-denied close code with an empty
/// reason, the Server's accept answers `AccessDenied`, and no session is
/// published on either side. With the shared refusal observer installed on
/// the Server's live table before the second unlisted dial, that dial is
/// observed with a local timestamp, a later dial is observed again, and an
/// explicitly `Refused` key is denied but recorded nowhere. The known
/// contact's control connection is untouched.
///
/// Ordering note: the first unlisted dial runs before the shared refusal
/// observer is installed, so it is recorded nowhere; the observer only sees
/// the dials after installation.
/// cancel-safe: NO — the outer deadline aborts fixture tasks.
#[tokio::test(flavor = "multi_thread")]
async fn an_unlisted_peer_on_the_native_data_path_is_closed_with_the_denial_code() {
    use iroh::endpoint::{ConnectionError, VarInt};

    let unlisted = Identity::generate();
    let explicitly_refused = Identity::generate();
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut fixture = Fixture::start().await;
        // The actual server slot count: refusals must never change it.
        let server_permits = fixture.server.admission_slots().available_permits();
        assert!(server_permits > 0);
        // A present but explicitly refused key: denied, never recorded.
        let refused_key = PeerKey::from_iroh(explicitly_refused.transport_key().public());
        let refused_allowlist = fixture.server.allowlist();
        refused_allowlist.allow(refused_key).unwrap();
        refused_allowlist
            .set_access(refused_key, crate::network::KeyAccess::Refused)
            .unwrap();

        let stranger = Endpoint::bind(
            &unlisted,
            loopback(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let stranger_key = PeerKey::from_iroh(unlisted.transport_key().public());
        let target = EndpointAddr::from_parts(
            fixture.server.id(),
            [TransportAddr::Ip(fixture.server.local_addr())],
        );
        // An async closure, so both arguments stay references: no move of
        // the shared target and no per-call borrow clash on the endpoint.
        let dial = async |endpoint: &Endpoint, target: &EndpointAddr| {
            endpoint.inner.connect(target.clone(), ALPN).await.unwrap()
        };
        let (outbound, denied) = tokio::join!(dial(&stranger, &target), fixture.server.accept());
        assert!(
            matches!(denied, Err(NetworkError::AccessDenied)),
            "the Server must deny the unlisted handshake, got {denied:?}"
        );
        assert_eq!(
            fixture.server.admission_slots().available_permits(),
            server_permits,
            "a refused data handshake takes no server session permit"
        );
        let closed = outbound.closed().await;
        match closed {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, VarInt::from_u32(1));
                assert!(close.reason.is_empty(), "the denial reason must be empty");
            }
            other => panic!("expected the application denial close, got {other:?}"),
        }

        // #963.2: install the shared observer after the first dial has fully
        // closed — it sees just post-install refusals, with no backlog.
        let receiver = fixture.server.allowlist().install_refusal_observer();
        assert!(receiver.take().is_empty(), "no backlog at installation");

        // A second unlisted dial, now observed: the first recorded refusal.
        let (outbound, denied) = tokio::join!(dial(&stranger, &target), fixture.server.accept());
        assert!(matches!(denied, Err(NetworkError::AccessDenied)));
        let closed = outbound.closed().await;
        let ConnectionError::ApplicationClosed(close) = closed else {
            panic!("expected the application denial close, got {closed:?}")
        };
        assert_eq!(close.error_code, VarInt::from_u32(1));
        assert!(close.reason.is_empty());
        assert_eq!(
            fixture.server.admission_slots().available_permits(),
            server_permits,
            "no refusal changed the server slot count"
        );
        let records = receiver.take();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].key, stranger_key);
        assert!(records[0].at_millis > 0, "the record carries a timestamp");

        // A third unlisted dial proves the observer re-records the stranger.
        let (outbound, denied) = tokio::join!(dial(&stranger, &target), fixture.server.accept());
        assert!(matches!(denied, Err(NetworkError::AccessDenied)));
        let closed = outbound.closed().await;
        assert!(matches!(closed, ConnectionError::ApplicationClosed(_)));
        let records = receiver.take();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].key, stranger_key, "{records:?}");

        // The explicitly refused key gets the same denial but no record.
        let refused_client = Endpoint::bind(
            &explicitly_refused,
            loopback(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let (outbound, denied) =
            tokio::join!(dial(&refused_client, &target), fixture.server.accept());
        assert!(matches!(denied, Err(NetworkError::AccessDenied)));
        let closed = outbound.closed().await;
        match closed {
            ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, VarInt::from_u32(1));
                assert!(close.reason.is_empty());
            }
            other => panic!("expected the application denial close, got {other:?}"),
        }
        assert!(
            receiver.take().is_empty(),
            "an explicit Refused key is never recorded"
        );
        assert_eq!(
            fixture.server.admission_slots().available_permits(),
            server_permits,
            "a refused data handshake takes no server session permit"
        );

        let (outbound, denied) = tokio::join!(
            stranger
                .inner
                .connect(target.clone(), crate::network::CONTROL_ALPN),
            fixture.server.accept()
        );
        assert!(
            matches!(denied, Err(NetworkError::AccessDenied)),
            "{denied:?}"
        );
        let closed = outbound.unwrap().closed().await;
        assert!(matches!(
            closed,
            ConnectionError::ApplicationClosed(close) if close.error_code == VarInt::from_u32(1)
        ));
        assert!(
            receiver.take().is_empty(),
            "a control-only attempt is never recorded"
        );
        refused_client.close().await;
        stranger.close().await;
        fixture.control_is_open().await;
        fixture.close().await;
    })
    .await
    .expect("bounded unlisted native denial fixture");
}
