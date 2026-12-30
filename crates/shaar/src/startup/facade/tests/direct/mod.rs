//! The direct shape end to end over loopback QUIC: a handler and a fixed TCP target
//! serve exact bytes, and a key outside the allowlist reaches neither.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::identity;
use crate::config::{ConfigError, ValidationKind};
use crate::identity::Identity;
use crate::network::ServiceStream;
use crate::startup::facade::{
    AllowList, Client, PeerKey, RunningClient, RunningServer, SdkError, Server, ServerBuilder,
    Service, StreamPath,
};

pub(crate) const WAIT: Duration = Duration::from_secs(20);

pub(crate) fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

pub(crate) fn key(seed: u8) -> PeerKey {
    PeerKey::of(&identity(seed))
}

/// A fresh Server identity per call, so parallel direct tests never share a key.
pub(crate) fn fresh_identity() -> Identity {
    static INDEX: AtomicU32 = AtomicU32::new(0);
    let index = INDEX.fetch_add(1, Ordering::SeqCst);
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(b"l5Dr");
    seed[4..8].copy_from_slice(&index.to_be_bytes());
    Identity::from_seed(seed)
}

pub(crate) fn server_builder_for(identity: Identity) -> ServerBuilder {
    Server::builder(identity)
        .allow(AllowList::new([key(2)]).unwrap())
        .bind(loopback())
}

pub(crate) fn server_builder() -> ServerBuilder {
    server_builder_for(fresh_identity())
}

pub(crate) async fn client_of(seed: u8, server: &RunningServer) -> Result<RunningClient, SdkError> {
    let address = server
        .local_addr()
        .expect("a started Server has an address");
    Client::builder(identity(seed), server.key())
        .server_address(address)
        .build()
        .expect("client builds")
        .start()
        .await
}

/// Settings whose handshake with a silent address ends after 1.2 s.
pub(crate) fn quick_settings() -> crate::ConnectionSettings {
    crate::ConnectionSettings::default()
        .with_check_interval_ms(500)
        .with_path_idle_ms(1_100)
        .with_idle_ms(1_200)
        .with_retry_base_ms(100)
        .with_retry_cap_ms(100)
}

/// The outcome of `call` and how many connections it tried at `silent`, which answers nothing:
/// each attempt is a QUIC connection with a destination id of its own.
pub(crate) async fn attempts_at<T>(
    silent: &tokio::net::UdpSocket,
    call: impl std::future::Future<Output = T>,
) -> (T, usize) {
    let mut ids = std::collections::HashSet::new();
    let mut packet = [0; 2048];
    let mut note = |packet: &[u8]| {
        assert!(packet.len() > 6 && packet[0] & 0x80 != 0, "a long header");
        ids.insert(packet[6..6 + usize::from(packet[5])].to_vec());
    };
    let mut call = std::pin::pin!(call);
    let outcome = loop {
        tokio::select! {
            biased;
            received = silent.recv_from(&mut packet) => note(&packet[..received.unwrap().0]),
            outcome = &mut call => break outcome,
        }
    };
    while let Ok((length, _)) = silent.try_recv_from(&mut packet) {
        note(&packet[..length]);
    }
    (outcome, ids.len())
}

/// One request/response on a fresh stream: write and finish while reading to the end,
/// so a reply larger than the flow-control window cannot deadlock the exchange.
pub(crate) async fn exchange(client: &RunningClient, request: &[u8]) -> Vec<u8> {
    let stream = timeout(WAIT, client.connect())
        .await
        .expect("stream opens in time")
        .expect("stream opens");
    let (mut read, mut write) = tokio::io::split(stream);
    let writing = async {
        write.write_all(request).await.unwrap();
        write.shutdown().await.unwrap();
    };
    let reading = async {
        let mut reply = Vec::new();
        read.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let ((), reply) = timeout(WAIT, async { tokio::join!(writing, reading) })
        .await
        .expect("exchange in time");
    reply
}

/// A TCP echo service; the counter records accepted connections.
pub(super) async fn echo_target() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(loopback()).await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    (address, accepted)
}

/// A TCP service that answers every request with one fixed reply and counts
/// accepted connections; distinct replies distinguish two targets.
pub(super) async fn reply_target(reply: &'static [u8]) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = timeout(WAIT, TcpListener::bind(loopback()))
        .await
        .expect("listener binds in time")
        .unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok(Ok((stream, _))) = timeout(WAIT, listener.accept()).await {
            count.fetch_add(1, Ordering::SeqCst);
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let _ = timeout(WAIT, read.read_to_end(&mut request)).await;
                let _ = timeout(WAIT, write.write_all(reply)).await;
                let _ = timeout(WAIT, write.shutdown()).await;
            });
        }
    });
    (address, accepted)
}

/// A handler that answers `pong:<request>:<peer key>` and counts its calls.
pub(crate) fn pong_handler(
    calls: Arc<AtomicUsize>,
) -> impl Fn(PeerKey, ServiceStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
+ Send
+ Sync
+ 'static {
    move |peer, mut stream| {
        let calls = Arc::clone(&calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            let mut reply = b"pong:".to_vec();
            reply.extend(request);
            reply.extend(format!(":{peer}").bytes());
            stream.write_all(&reply).await.unwrap();
            stream.shutdown().await.unwrap();
        })
    }
}

mod exchange;
mod install;
mod lifecycle;
mod reaping;
mod slow;
mod targets;

/// Ordered regressions for the direct shape's denial seams in
/// `client::answer_open`, `client::finish_session` and `client::direct_open`.
mod denial_tests {
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Waker};

    use tokio::sync::mpsc;
    use tokio::task::JoinSet;

    use super::{WAIT, loopback};
    use tokio::time::timeout;

    use crate::network::ForwardError;
    use crate::startup::facade::client::{Open, answer_open, direct_open, finish_direct};
    use crate::startup::facade::{OpenedStream, PeerKey, SdkError};

    /// A drop witness: the flag flips when the owning future is destroyed.
    struct Witness(Arc<AtomicBool>);

    impl Drop for Witness {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Queues one `direct_open`, delivers `failure` through the captured
    /// request, publishes the evidence and returns the caller's outcome.
    async fn delivered(failure: ForwardError, publish: bool) -> Result<OpenedStream, SdkError> {
        let (opener, mut requests) = mpsc::channel::<Open>(8);
        let denied = AtomicBool::new(false);
        let mut open = pin!(direct_open(&opener, &denied));
        // One manual poll: the caller parks after queueing the request.
        assert!(matches!(
            open.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
        let queued = requests.try_recv().expect("the request is queued");
        assert!(queued.reply.send(Err(failure)).is_ok());
        denied.store(publish, Ordering::SeqCst);
        open.await
    }

    /// Test 1: a parked `direct_open` queues its request; `answer_open` fed
    /// that request publishes the evidence before answering, and the caller
    /// then reads the published refusal as access denied.
    #[tokio::test]
    async fn a_published_worker_denial_reaches_the_parked_caller() {
        let (opener, mut requests) = mpsc::channel::<Open>(8);
        let denied = AtomicBool::new(false);
        let mut open = pin!(direct_open(&opener, &denied));
        assert!(matches!(
            open.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
        let queued = requests.try_recv().expect("the request is queued");
        let evidence = Arc::new(AtomicBool::new(false));
        let sampler = Arc::clone(&evidence);
        answer_open(
            queued.reply,
            &denied,
            async move {
                sampler.store(true, Ordering::SeqCst);
                Err(ForwardError::Deadline)
            },
            || evidence.load(Ordering::SeqCst),
        )
        .await;
        assert!(evidence.load(Ordering::SeqCst), "the evidence was sampled");
        assert!(denied.load(Ordering::SeqCst), "the flag was published");
        assert!(matches!(open.await, Err(SdkError::AccessDenied)));
    }

    /// Test 2: the teardown abort drops the pending worker's witness before
    /// the second sample, denies the outcome, and a later open over a dropped
    /// queue reads the published refusal instead of a closed channel.
    #[tokio::test]
    async fn an_aborted_workers_witness_denies_the_later_open() {
        let denied = AtomicBool::new(false);
        let dropped = Arc::new(AtomicBool::new(false));
        let mut workers = JoinSet::new();
        let guard = Witness(Arc::clone(&dropped));
        workers.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        assert!(!dropped.load(Ordering::SeqCst), "the worker owns it");
        let outcome = finish_direct(Ok(()), &mut workers, &denied, || {
            dropped.load(Ordering::SeqCst)
        })
        .await;
        assert!(dropped.load(Ordering::SeqCst), "the abort dropped it");
        assert!(matches!(outcome, Err(SdkError::AccessDenied)));
        let (opener, requests) = mpsc::channel::<Open>(8);
        drop(requests);
        assert!(matches!(
            direct_open(&opener, &denied).await,
            Err(SdkError::AccessDenied)
        ));
    }

    /// Test 3: a refusal delivered before the evidence is published reads as
    /// access denied for the reclassified classes, while the budget and
    /// target classes keep their own classification.
    #[tokio::test]
    async fn delivered_refusals_follow_the_published_flag() {
        for refusal in [
            ForwardError::Deadline,
            ForwardError::StreamReset,
            ForwardError::Io(std::io::ErrorKind::Other),
            ForwardError::Protocol,
            ForwardError::PeerClosed,
            ForwardError::PathUnavailable,
        ] {
            assert!(matches!(
                delivered(refusal, false).await,
                Err(SdkError::Forward(error)) if error == refusal
            ));
            assert!(matches!(
                delivered(refusal, true).await,
                Err(SdkError::AccessDenied)
            ));
        }
        for kept in [
            ForwardError::LimitReached,
            ForwardError::Capacity,
            ForwardError::TargetUnavailable,
        ] {
            assert!(matches!(
                delivered(kept, true).await,
                Err(SdkError::Forward(error)) if error == kept
            ));
        }
    }

    /// A fixed paired-identity seed: the two-byte Wide tag keeps the pair unique.
    fn teardown_identity(tag: u8) -> crate::identity::Identity {
        let mut seed = [0; 32];
        seed[..2].copy_from_slice(&[0xE0, tag]);
        crate::identity::Identity::from_seed(seed)
    }

    /// One real loopback session pair; both endpoints and both sessions stay alive.
    async fn teardown_pair() -> (
        crate::network::Endpoint,
        crate::network::Endpoint,
        crate::network::Session,
        crate::network::Session,
    ) {
        use crate::network::{Allowlist, Endpoint, Limits};

        let limits = Limits::new(1).unwrap();
        let (server_id, client_id) = (teardown_identity(1), teardown_identity(2));
        let (server_key, client_key) = (PeerKey::of(&server_id), PeerKey::of(&client_id));
        let mut server = timeout(
            WAIT,
            Endpoint::bind(
                &server_id,
                loopback(),
                Allowlist::new(&[client_key]).unwrap(),
                limits,
            ),
        )
        .await
        .expect("the server endpoint binds in time")
        .expect("the server endpoint binds");
        let client = timeout(
            WAIT,
            Endpoint::bind(&client_id, loopback(), Allowlist::default(), limits),
        )
        .await
        .expect("the client endpoint binds in time")
        .expect("the client endpoint binds");
        let address = server.local_addr();
        let (dialed, accepted) = timeout(WAIT, async {
            tokio::join!(client.connect(server_key, address), server.accept())
        })
        .await
        .expect("the session pair settles in time");
        (server, client, dialed.unwrap(), accepted.unwrap())
    }

    /// Test 4: the teardown sampler of a real session records the redacted close
    /// category — including an explicit absence of a close reason — through the
    /// shared production `finish_session` boundary that owns the sampler
    /// selection, without printing anything.
    #[tokio::test]
    async fn teardown_samples_the_redacted_close_category_including_its_absence() {
        use crate::startup::facade::client::finish_session;

        let (server, client, dialed, accepted) = teardown_pair().await;
        let probe = crate::network::refusal_probe::watch(accepted.peer_id(), dialed.peer_id());
        let mut workers = JoinSet::new();
        let denied = AtomicBool::new(false);

        let outcome = timeout(WAIT, finish_session(Ok(()), &mut workers, &denied, &dialed))
            .await
            .expect("the teardown resolves in time");
        assert!(outcome.is_ok(), "an open session is not denied");
        assert!(format!("{probe:?}").contains("session teardown no-close-reason"));

        let expected = iroh::endpoint::VarInt::from_u32(0);
        accepted
            .close_handle()
            .close(expected, b"redaction sentinel");
        let reason = timeout(WAIT, dialed.close_handle().closed())
            .await
            .expect("the peer close resolves in time");
        assert!(matches!(
            reason,
            iroh::endpoint::ConnectionError::ApplicationClosed(_)
        ));

        let outcome = timeout(WAIT, finish_session(Ok(()), &mut workers, &denied, &dialed))
            .await
            .expect("the teardown resolves in time");
        assert!(outcome.is_ok(), "an ordinary close is not denied");
        assert!(!denied.load(Ordering::SeqCst));
        assert!(!format!("{probe:?}").contains("redaction sentinel"));
        assert!(
            format!("{probe:?}").contains(&format!("session teardown application {expected:?}"))
        );

        drop(dialed);
        drop(accepted);
        server.close().await;
        client.close().await;
    }
}
