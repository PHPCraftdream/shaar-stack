//! The direct-only coordinator: one session to the Server, one stream for each
//! accepted local connection.

use std::{error::Error, future::Future, net::SocketAddr, sync::Arc, time::Duration};

use shaar::network::{Endpoint, ForwardError, ForwardStats, NetworkError, Session, observe};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Instant, sleep},
};

use super::{report_stderr, shutdown_signal};

const MAX_CLIENTS: usize = 16;
const MAX_ATTEMPTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const BACKOFF: Duration = Duration::from_millis(250);

/// Where the coordinator takes local connections from; tests make it fail.
pub(super) trait LocalAccept {
    /// cancel-safe: YES — a dropped accept loses no connection.
    fn accept(&mut self) -> impl Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send;
}

impl LocalAccept for TcpListener {
    fn accept(&mut self) -> impl Future<Output = std::io::Result<(TcpStream, SocketAddr)>> + Send {
        TcpListener::accept(self)
    }
}

/// Pause after a failed local accept (for example descriptor exhaustion, which
/// fails again immediately): 10 ms doubling to 1 s, reset by a successful accept.
/// The pause is part of the next accept, so the loop keeps serving meanwhile.
/// The same rule as the SDK loops of `shaar`.
#[derive(Default)]
struct AcceptPause {
    failures: u32,
    resume: Option<Instant>,
}

impl AcceptPause {
    const BASE: Duration = Duration::from_millis(10);
    const CAP: Duration = Duration::from_secs(1);

    /// cancel-safe: YES if `accept` is; the end of the pause is kept.
    async fn wait<T>(
        &self,
        accept: impl Future<Output = std::io::Result<T>>,
    ) -> std::io::Result<T> {
        if let Some(at) = self.resume {
            tokio::time::sleep_until(at).await;
        }
        accept.await
    }

    /// The accepted value, or `None` after a failure, which starts the next pause.
    fn settle<T>(&mut self, accepted: std::io::Result<T>) -> Option<T> {
        match accepted {
            Ok(value) => {
                self.failures = 0;
                self.resume = None;
                Some(value)
            }
            Err(_) => {
                report_stderr("shaar: local accept failed");
                let delay = Self::BASE
                    .saturating_mul(1_u32 << self.failures.min(16))
                    .min(Self::CAP);
                self.failures = self.failures.saturating_add(1);
                self.resume = Some(Instant::now() + delay);
                None
            }
        }
    }
}

async fn dial(
    endpoint: &Endpoint,
    key_hex: &str,
    address: SocketAddr,
) -> Result<Session, NetworkError> {
    let mut retry = 0u32;
    loop {
        let attempt = async {
            let peer = key_hex.parse().map_err(|_| NetworkError::InvalidAddress)?;
            endpoint.connect(peer, address).await
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
            Ok(Ok(session)) => return Ok(session),
            Ok(Err(error @ NetworkError::AccessDenied))
            | Ok(Err(error @ NetworkError::PeerMismatch)) => return Err(error),
            Ok(Err(error)) if retry + 1 >= MAX_ATTEMPTS => return Err(error),
            Err(_) if retry + 1 >= MAX_ATTEMPTS => return Err(NetworkError::Deadline),
            _ => {
                retry += 1;
                sleep(BACKOFF * retry).await;
            }
        }
    }
}

pub(super) async fn admission_live(session: &Session) -> bool {
    tokio::select! {
        biased;
        _ = session.closed() => false,
        _ = std::future::ready(()) => true,
    }
}

async fn handle_stream(
    session: Arc<Session>,
    stream: TcpStream,
) -> Result<ForwardStats, ForwardError> {
    session.forward(stream).await
}

pub(super) fn worker_failure(
    result: Result<Result<ForwardStats, ForwardError>, tokio::task::JoinError>,
    cancelling: bool,
) -> Option<Box<dyn Error + Send + Sync>> {
    match result {
        Ok(outcome) => {
            observe::emit(observe::session_line(
                observe::Product::Client,
                observe::RoutePath::Native,
                observe::SessionOutcome::of_worker(&outcome),
            ));
            match outcome {
                Err(ForwardError::TaskFailure) => Some(Box::new(ForwardError::TaskFailure)),
                _ => None,
            }
        }
        Err(error) if !cancelling || !error.is_cancelled() => Some(Box::new(error)),
        Err(_) => None,
    }
}

pub(super) async fn abort_workers(
    workers: &mut JoinSet<Result<ForwardStats, ForwardError>>,
) -> Option<Box<dyn Error + Send + Sync>> {
    workers.abort_all();
    let mut failure = None;
    while let Some(result) = workers.join_next().await {
        if let Some(error) = worker_failure(result, true) {
            failure.get_or_insert(error);
        }
    }
    failure
}

pub(super) async fn coordinate(
    listener: TcpListener,
    endpoint: Endpoint,
    key_hex: String,
    address: SocketAddr,
    program: &'static str,
) -> Result<(), Box<dyn Error>> {
    coordinate_until(
        listener,
        endpoint,
        key_hex,
        address,
        shutdown_signal(),
        program,
    )
    .await
    .map_err(|error| error as Box<dyn Error>)
}

pub(super) async fn coordinate_until<
    F: std::future::Future<Output = Result<(), std::io::Error>>,
>(
    listener: TcpListener,
    endpoint: Endpoint,
    key_hex: String,
    address: SocketAddr,
    shutdown: F,
    program: &'static str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    coordinate_with_workers(
        listener,
        endpoint,
        key_hex,
        address,
        shutdown,
        JoinSet::new(),
        program,
    )
    .await
}

pub(super) async fn coordinate_with_workers<
    L: LocalAccept,
    F: std::future::Future<Output = Result<(), std::io::Error>>,
>(
    mut listener: L,
    endpoint: Endpoint,
    key_hex: String,
    address: SocketAddr,
    shutdown: F,
    mut workers: JoinSet<Result<ForwardStats, ForwardError>>,
    program: &'static str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut session: Option<Arc<Session>> = None;
    let mut stopping = Box::pin(shutdown);
    let mut failure: Option<Box<dyn Error + Send + Sync>> = None;
    let mut accepts = AcceptPause::default();
    'coordinator: loop {
        let monitored = session.clone();
        tokio::select! {
            biased;
            signal = &mut stopping => { if let Err(error) = signal { failure = Some(Box::new(error)); } break; }
            _ = async { if let Some(active) = monitored { active.closed().await; } }, if session.is_some() => {
                session = None;
                if let Some(error) = abort_workers(&mut workers).await { failure = Some(error); break; }
            }
            result = workers.join_next(), if !workers.is_empty() => {
                if let Some(error) = result.and_then(|result| worker_failure(result, false)) { failure = Some(error); break; }
            }
            incoming = accepts.wait(listener.accept()), if workers.len() < MAX_CLIENTS => {
                // A failed accept ends nothing: the next one is paced.
                let Some((stream, _)) = accepts.settle(incoming) else { continue; };
                // Admission liveness is checked before forwarding begins. If closure
                // raced with accept, retire this generation and dial for this socket.
                if let Some(active) = session.clone()
                    && !admission_live(&active).await
                {
                    session = None;
                    if let Some(error) = abort_workers(&mut workers).await {
                        failure = Some(error);
                        break 'coordinator;
                    }
                }
                if session.is_none() {
                    let route_started = std::time::Instant::now();
                    let connected = tokio::select! {
                        signal = &mut stopping => {
                            if let Err(error) = signal { failure = Some(Box::new(error)); }
                            break 'coordinator;
                        }
                        result = dial(&endpoint, &key_hex, address) => match result {
                            Ok(value) => Some(value),
                            Err(error) => {
                                report_stderr(format_args!("{program}: dial failed: {error}"));
                                None
                            }
                        }
                    };
                    let Some(connected) = connected else { continue; };
                    observe::emit(observe::client_route(
                        observe::RoutePath::Native,
                        observe::ResolveObservation::cached(0, 1),
                        observe::elapsed_ms(route_started),
                    ));
                    session = Some(Arc::new(connected));
                }
                workers.spawn(handle_stream(session.as_ref().expect("session established").clone(), stream));
            }
        }
    }
    if let Some(error) = abort_workers(&mut workers).await {
        failure.get_or_insert(error);
    }
    if let Some(session) = session.take() {
        drop(session);
    }
    drop(listener);
    endpoint.close().await;
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use shaar::{
        identity::Identity,
        network::{Allowlist, Limits},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::{mpsc, oneshot},
        time::timeout,
    };

    use super::*;

    /// A listener that fails one accept for each message on `failures`.
    struct Failing {
        listener: TcpListener,
        failures: mpsc::Receiver<()>,
    }

    impl LocalAccept for Failing {
        async fn accept(&mut self) -> std::io::Result<(TcpStream, SocketAddr)> {
            tokio::select! {
                biased;
                Some(()) = self.failures.recv() => Err(std::io::Error::other("no descriptors")),
                accepted = self.listener.accept() => accepted,
            }
        }
    }

    /// A listener whose every accept fails at once, as a lasting error does.
    struct Broken(Arc<AtomicUsize>);

    impl LocalAccept for Broken {
        async fn accept(&mut self) -> std::io::Result<(TcpStream, SocketAddr)> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::other("no descriptors"))
        }
    }

    async fn endpoint(identity: &Identity, allow: Allowlist) -> Endpoint {
        let bind = "127.0.0.1:0".parse().unwrap();
        Endpoint::bind(identity, bind, allow, Limits::new(1).unwrap())
            .await
            .unwrap()
    }

    async fn echoes(stream: &mut TcpStream, bytes: &[u8]) {
        stream.write_all(bytes).await.unwrap();
        let mut got = vec![0; bytes.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, bytes);
    }

    #[tokio::test]
    async fn a_stream_survives_a_failed_accept_and_the_next_one_is_served() {
        timeout(Duration::from_secs(30), async {
            let client = endpoint(&Identity::from_seed([141; 32]), Allowlist::default()).await;
            let server_id = Identity::from_seed([142; 32]);
            let allow = Allowlist::new(&[client.id()]).unwrap();
            let mut server = endpoint(&server_id, allow).await;
            let server_address = server.local_addr();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_address = target.local_addr().unwrap();
            let echo = tokio::spawn(async move {
                let mut streams = JoinSet::new();
                loop {
                    let (mut stream, _) = target.accept().await.unwrap();
                    streams.spawn(async move {
                        let (mut read, mut write) = stream.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
            });
            let (stop_server, server_stopped) = oneshot::channel::<()>();
            let serving = tokio::spawn(async move {
                let mut session = server.accept().await.unwrap();
                let _ = session
                    .serve(target_address, async {
                        let _ = server_stopped.await;
                    })
                    .await;
                server.close().await;
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (fail, failures) = mpsc::channel(1);
            let (stop, stopped) = oneshot::channel::<()>();
            let coordinator = tokio::spawn(coordinate_with_workers(
                Failing { listener, failures },
                client,
                server_id
                    .public_key_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                server_address,
                async move {
                    let _ = stopped.await;
                    Ok(())
                },
                JoinSet::new(),
                "shaar-client",
            ));
            let mut first = TcpStream::connect(address).await.unwrap();
            echoes(&mut first, b"before").await;
            fail.send(()).await.unwrap();
            let mut second = TcpStream::connect(address).await.unwrap();
            echoes(&mut second, b"next").await;
            assert_eq!(fail.capacity(), 1, "the failure was taken");
            echoes(&mut first, b"after").await;
            stop.send(()).unwrap();
            coordinator.await.unwrap().unwrap();
            let _ = stop_server.send(());
            serving.await.unwrap();
            echo.abort();
        })
        .await
        .expect("accept failure deadline");
    }

    #[tokio::test]
    async fn a_lasting_accept_error_is_paced_and_does_not_delay_stop() {
        timeout(Duration::from_secs(30), async {
            let client = endpoint(&Identity::from_seed([143; 32]), Allowlist::default()).await;
            let calls = Arc::new(AtomicUsize::new(0));
            let (stop, stopped) = oneshot::channel::<()>();
            let coordinator = tokio::spawn(coordinate_with_workers(
                Broken(Arc::clone(&calls)),
                client,
                String::new(),
                "127.0.0.1:9".parse().unwrap(),
                async move {
                    let _ = stopped.await;
                    Ok(())
                },
                JoinSet::new(),
                "shaar-client",
            ));
            sleep(Duration::from_millis(500)).await;
            assert!(!coordinator.is_finished(), "the error ends nothing");
            // Pauses of 10, 20, 40, 80, 160 and 320 ms: a loop that spins makes thousands.
            let seen = calls.load(Ordering::SeqCst);
            assert!((2..=8).contains(&seen), "{seen} accepts in 500 ms");
            stop.send(()).unwrap();
            coordinator.await.unwrap().unwrap();
        })
        .await
        .expect("lasting accept failure deadline");
    }

    #[tokio::test]
    async fn accept_pauses_double_to_a_cap_and_a_success_resets() {
        let mut accepts = AcceptPause::default();
        for millis in [10, 20, 40, 80, 160, 320, 640, 1000, 1000] {
            let pause = Duration::from_millis(millis);
            let before = Instant::now();
            let failed = Err::<(), _>(std::io::Error::other("full"));
            assert!(accepts.settle(failed).is_none());
            let resume = accepts.resume.unwrap();
            assert!(resume >= before + pause && resume <= Instant::now() + pause);
        }
        assert_eq!(accepts.settle(Ok(())), Some(()));
        assert!(accepts.resume.is_none());
    }
}
