//! The direct-only coordinator: one session to the Server, one stream for each
//! accepted local connection.

use std::{error::Error, future::Future, net::SocketAddr, sync::Arc};

use shaar::{
    ConnectionSettings,
    network::{Endpoint, ForwardError, ForwardStats, NetworkError, Session, observe},
    startup::{PacedAccept, dial_direct},
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

use super::{report_stderr, shutdown_signal};

const MAX_CLIENTS: usize = 16;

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
    settings: ConnectionSettings,
    program: &'static str,
) -> Result<(), Box<dyn Error>> {
    coordinate_with_workers(
        listener,
        endpoint,
        key_hex,
        (address, settings),
        shutdown_signal(),
        JoinSet::new(),
        program,
    )
    .await
    .map_err(|error| error as Box<dyn Error>)
}

/// With the settings of a file that names none.
#[cfg(test)]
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
        (address, ConnectionSettings::default()),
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
    (address, settings): (SocketAddr, ConnectionSettings),
    shutdown: F,
    mut workers: JoinSet<Result<ForwardStats, ForwardError>>,
    program: &'static str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut session: Option<Arc<Session>> = None;
    let mut stopping = Box::pin(shutdown);
    let mut failure: Option<Box<dyn Error + Send + Sync>> = None;
    let mut accepts = PacedAccept::default();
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
                    let dialed = async {
                        let peer = key_hex.parse().map_err(|_| NetworkError::InvalidAddress)?;
                        dial_direct(&endpoint, peer, address, settings).await
                    };
                    let connected = tokio::select! {
                        signal = &mut stopping => {
                            if let Err(error) = signal { failure = Some(Box::new(error)); }
                            break 'coordinator;
                        }
                        result = dialed => match result {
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
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use shaar::{
        identity::Identity,
        network::{Allowlist, Limits},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::{mpsc, oneshot},
        time::{sleep, timeout},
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
                (server_address, ConnectionSettings::default()),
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
                (
                    "127.0.0.1:9".parse().unwrap(),
                    ConnectionSettings::default(),
                ),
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

    /// Turns red if the dial of the command line has attempts of its own again.
    #[tokio::test]
    async fn a_silent_server_is_dialed_as_often_as_the_settings_say() {
        timeout(Duration::from_secs(60), async {
            let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let settings = ConnectionSettings::default()
                .with_check_interval_ms(500)
                .with_path_idle_ms(1_100)
                .with_idle_ms(1_200)
                .with_max_attempts(1);
            let bind = "127.0.0.1:0".parse().unwrap();
            let (allow, limits) = (Allowlist::default(), Limits::new(1).unwrap());
            let own = Identity::from_seed([144; 32]);
            let client = Endpoint::bind_with_settings(&own, bind, allow, limits, settings);
            let client = client.await.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (stop, stopped) = oneshot::channel::<()>();
            let server = Identity::from_seed([145; 32]).public_key_bytes();
            let coordinator = tokio::spawn(coordinate_with_workers(
                listener,
                client,
                server.iter().map(|byte| format!("{byte:02x}")).collect(),
                (silent.local_addr().unwrap(), settings),
                async move {
                    let _ = stopped.await;
                    Ok(())
                },
                JoinSet::new(),
                "shaar-client",
            ));
            let mut local = TcpStream::connect(address).await.unwrap();
            // The failed dial drops the local connection.
            let mut end = [0; 1];
            assert!(!matches!(local.read(&mut end).await, Ok(1..)));
            stop.send(()).unwrap();
            coordinator.await.unwrap().unwrap();
            // Each attempt is a QUIC connection with a destination id of its own.
            let (mut attempts, mut packet) = (std::collections::HashSet::new(), [0; 2048]);
            while let Ok((length, _)) = silent.try_recv_from(&mut packet) {
                assert!(length > 6 && packet[0] & 0x80 != 0, "a long header");
                attempts.insert(packet[6..6 + usize::from(packet[5])].to_vec());
            }
            assert_eq!(attempts.len(), 1);
        })
        .await
        .expect("silent server deadline");
    }
}
