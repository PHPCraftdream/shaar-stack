//! Paced native dialing for the direct-only Client.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use super::actions::ClientAction;
use crate::config::ClientConfig;
use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, Endpoint, History, Limits, NetworkError, Session};
use crate::path::PathKind;
use crate::startup::facade::{ClientStatus, SdkError, StreamPath};
use crate::{ConnectionActionError as Error, ConnectionObserver};

/// The socket survives an operator disconnect; only the current session is replaced.
pub(in crate::startup) struct Direct {
    endpoint: Endpoint,
    server: PeerKey,
    address: SocketAddr,
    budget: crate::path::ActionState,
    current: Option<Arc<Session>>,
    view: watch::Sender<Option<ConnectionObserver>>,
    status: watch::Sender<ClientStatus>,
    history: History,
}

impl Direct {
    pub(in crate::startup) async fn start(
        config: &ClientConfig,
        identity: &Identity,
        shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
        status: &watch::Sender<ClientStatus>,
        history: History,
    ) -> Result<Option<Self>, SdkError> {
        let address = config
            .server_address()
            .ok_or(SdkError::Setup("the direct shape needs server_address"))?;
        let bind = if address.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        let limits = Limits::new(1).map_err(SdkError::from)?;
        let endpoint = Endpoint::bind_with_settings(
            identity,
            bind,
            Allowlist::default(),
            limits,
            config.connection(),
        )
        .await
        .map_err(SdkError::from)?;
        let mut owner = Self {
            endpoint,
            server: PeerKey::from_bytes(*config.server_key_bytes()).expect("validated key"),
            address,
            budget: crate::path::ActionState::default(),
            current: None,
            view: watch::channel(None).0,
            status: status.clone(),
            history,
        };
        let result = tokio::select! {
            biased;
            () = shutdown.as_mut() => None,
            result = owner.session() => Some(result),
        };
        match result {
            Some(Ok(_)) => Ok(Some(owner)),
            other => {
                owner.shutdown().await;
                other.transpose().map(|_| None).map_err(SdkError::from)
            }
        }
    }

    pub(in crate::startup) fn observer(&self) -> ConnectionObserver {
        let view = self.view.subscribe();
        let read = move || {
            view.has_changed().ok()?;
            Some(view.borrow().iter().cloned().collect())
        };
        ConnectionObserver::contact_with_history(read, self.history.clone())
    }

    pub(in crate::startup) fn current(&self) -> Option<&Session> {
        self.current.as_deref()
    }

    pub(in crate::startup) async fn closed(&self) -> NetworkError {
        match self.current() {
            Some(session) => session.closed().await,
            None => std::future::pending().await,
        }
    }

    async fn session(&mut self) -> Result<Arc<Session>, NetworkError> {
        if let Some(session) = &self.current {
            return Ok(Arc::clone(session));
        }
        let session = Arc::new(dial(&self.endpoint, self.server, self.address).await?);
        let observer = session.connection_observer();
        observer.bind_logical_history(self.history.clone());
        self.view.send_replace(Some(observer));
        self.current = Some(Arc::clone(&session));
        self.status.send_if_modified(|state| {
            let next = ClientStatus::Running {
                path: Some(StreamPath::Native),
            };
            std::mem::replace(state, next) != next
        });
        Ok(session)
    }

    /// Keep the same dial alive while answering non-disconnecting actions.
    pub(in crate::startup) async fn opening(
        &mut self,
        actions: &mut tokio::sync::mpsc::Receiver<ClientAction>,
    ) -> Result<Result<Arc<Session>, NetworkError>, ClientAction> {
        if self.current.is_some() {
            return Ok(self.session().await);
        }
        let mut dial = std::pin::pin!(self.session());
        loop {
            tokio::select! {
                biased;
                Some(action) = actions.recv() => {
                    match action {
                        close @ ClientAction::Disconnect(..) => return Err(close),
                        ClientAction::TryDirect(reply) => {
                            let _ = reply.send(Err(Error::Busy));
                        }
                        ClientAction::Prefer(kind, reply) => {
                            let result = match kind {
                                None | Some(PathKind::Native) => Ok(()),
                                _ => Err(Error::UnsupportedPath),
                            };
                            let _ = reply.send(result);
                        }
                    }
                }
                result = &mut dial => return Ok(result),
            }
        }
    }

    /// True requests a dial now, rather than waiting for stream demand. `interrupted` is whether
    /// a disconnect has ended a dial or a waiting open already.
    pub(in crate::startup) fn command(&mut self, action: ClientAction, interrupted: bool) -> bool {
        let (reply, result) = match action {
            ClientAction::TryDirect(reply) if self.current.is_none() => {
                let result = self.budget.request();
                let accepted = result.is_ok();
                let _ = reply.send(result);
                return accepted;
            }
            ClientAction::TryDirect(reply) => (reply, Err(Error::AlreadyDirect)),
            ClientAction::Prefer(None | Some(PathKind::Native), reply) => (reply, Ok(())),
            ClientAction::Prefer(_, reply) => (reply, Err(Error::UnsupportedPath)),
            ClientAction::Disconnect(reason, _, reply) => {
                let live = self.current.is_some();
                if let Some(session) = self.current.take() {
                    session.close_handle().close(0u32.into(), reason.as_bytes());
                    self.view.send_replace(None);
                    self.status
                        .send_replace(ClientStatus::Running { path: None });
                }
                let ended = live || interrupted;
                (reply, ended.then_some(()).ok_or(Error::NotConnected))
            }
        };
        let _ = reply.send(result);
        false
    }

    pub(in crate::startup) async fn shutdown(self) {
        drop(self.current);
        drop(self.view);
        self.endpoint.close().await;
    }
}

const MAX_ATTEMPTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const BACKOFF: Duration = Duration::from_millis(250);

/// Dials with a few paced attempts; a refusal by the Server is final.
async fn dial(
    endpoint: &Endpoint,
    key: PeerKey,
    address: SocketAddr,
) -> Result<Session, NetworkError> {
    let mut retry = 0u32;
    loop {
        #[cfg(feature = "peer-probe")]
        crate::network::refusal_probe::record(
            endpoint.id(),
            key,
            format_args!("direct attempt {}", retry + 1),
        );
        match tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect(key, address)).await {
            Ok(Ok(session)) => return Ok(session),
            Ok(Err(error @ (NetworkError::AccessDenied | NetworkError::PeerMismatch))) => {
                return Err(error);
            }
            Ok(Err(error)) if retry + 1 >= MAX_ATTEMPTS => return Err(error),
            Err(_) if retry + 1 >= MAX_ATTEMPTS => return Err(NetworkError::Deadline),
            _ => {
                retry += 1;
                tokio::time::sleep(BACKOFF * retry).await;
            }
        }
    }
}

use super::AcceptBackoff;

/// [`AcceptBackoff`] for a loop that keeps serving other events during the pause:
/// the pause is part of the next accept, not of the loop.
#[derive(Default)]
pub(in crate::startup) struct PacedAccept {
    backoff: AcceptBackoff,
    resume: Option<tokio::time::Instant>,
}

impl PacedAccept {
    /// cancel-safe: YES if `accept` is; the end of the pause is kept.
    pub(in crate::startup) async fn wait<T>(
        &self,
        accept: impl std::future::Future<Output = std::io::Result<T>>,
    ) -> std::io::Result<T> {
        if let Some(at) = self.resume {
            tokio::time::sleep_until(at).await;
        }
        accept.await
    }

    /// The accepted value, or `None` after a failure, which starts the next pause.
    pub(in crate::startup) fn settle<T>(&mut self, accepted: std::io::Result<T>) -> Option<T> {
        match accepted {
            Ok(value) => {
                self.backoff.succeeded();
                self.resume = None;
                Some(value)
            }
            Err(_) => {
                crate::network::observe::emit_str("shaar: local accept failed");
                self.resume = Some(tokio::time::Instant::now() + self.backoff.failed());
                None
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn direct_close_preserves_the_observer_and_redials_on_demand() {
    use crate::ConnectionState;
    use crate::startup::facade::tests::Flake959Guard;
    use crate::startup::facade::tests::direct::{
        WAIT, client_of, exchange, key, pong_handler, server_builder,
    };
    use tokio::time::timeout;

    let mut flake = Flake959Guard::new("server_start", || {
        "direct client: disconnect, redial, stop".into()
    });
    timeout(WAIT, async {
        let server = server_builder()
            .handler(pong_handler(Default::default()))
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        flake.mark("client_start");
        let mut client = client_of(2, &server).await.unwrap();
        flake.mark("live_actions");
        let view = client.watch_connection();
        let status = client.status();
        assert_eq!(client.try_direct().await, Err(Error::AlreadyDirect));
        assert_eq!(
            client.prefer(StreamPath::YggdrasilStandby).await,
            Err(Error::UnsupportedPath)
        );
        client.prefer(StreamPath::Native).await.unwrap();
        client.prefer_automatic().await.unwrap();
        assert_eq!(
            client.close(&"x".repeat(65)).await,
            Err(Error::InvalidReason)
        );
        assert_eq!(view.snapshot().state, ConnectionState::Open);
        let remote = server.watch_connection(key(2));
        let _ = exchange(&client, b"before").await;
        assert_eq!(remote.snapshot().last_close_reason, None);
        flake.mark("disconnect");
        let reason = "x".repeat(64);
        client.close(&reason).await.unwrap();
        assert_eq!(client.close("again").await, Err(Error::NotConnected));
        flake.mark("remote_reason");
        while remote.snapshot().last_close_reason.is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(remote.snapshot().last_close_reason, Some(reason));
        assert_eq!(view.snapshot().state, ConnectionState::Waiting);
        assert_eq!(*status.borrow(), ClientStatus::Running { path: None });
        flake.mark("redial");
        let reply = exchange(&client, b"again").await;
        assert_eq!(reply, format!("pong:again:{}", key(2)).into_bytes());
        assert_eq!(view.snapshot().path, Some(StreamPath::Native));
        assert_eq!(view.snapshot().state, ConnectionState::Open);
        flake.mark("client_stop");
        client.request_stop();
        client.wait().await.unwrap();
        flake.mark("ended_actions");
        assert_eq!(view.snapshot().state, ConnectionState::Ended);
        assert_eq!(client.try_direct().await, Err(Error::Ended));
        assert_eq!(client.prefer(StreamPath::Native).await, Err(Error::Ended));
        assert_eq!(client.prefer_automatic().await, Err(Error::Ended));
        assert_eq!(client.close("late").await, Err(Error::Ended));
        flake.mark("server_stop");
        server.shutdown().await.unwrap();
    })
    .await
    .expect("direct reconnect and post-stop commands finish in time");
}

#[cfg(test)]
#[tokio::test]
async fn direct_request_budget_survives_repeated_session_replacement() {
    use crate::startup::facade::tests::Flake959Guard;
    use crate::startup::facade::tests::direct::{
        WAIT, client_of, exchange, key, pong_handler, server_builder,
    };

    let mut flake = Flake959Guard::new("setup", || "direct rolling request window".into());
    tokio::time::timeout(WAIT, async {
        let server = server_builder()
            .handler(pong_handler(Default::default()))
            .build()
            .unwrap()
            .start()
            .await
            .unwrap();
        let client = client_of(2, &server).await.unwrap();
        let mut status = client.status();
        for _ in 0..4 {
            flake.mark("close");
            client.close("cycle").await.unwrap();
            flake.mark("try_direct");
            client.try_direct().await.unwrap();
            // No stream demand until the explicit request alone restored the path.
            let native = ClientStatus::Running {
                path: Some(StreamPath::Native),
            };
            drop(status.wait_for(|s| *s == native).await.unwrap());
            assert_eq!(client.try_direct().await, Err(Error::AlreadyDirect));
            let reply = exchange(&client, b"cycle").await;
            assert_eq!(reply, format!("pong:cycle:{}", key(2)).into_bytes());
            tokio::time::sleep(Duration::from_millis(1050)).await;
        }
        flake.mark("rolling_limit");
        client.close("limit").await.unwrap();
        assert_eq!(client.try_direct().await, Err(Error::RateLimited));
        flake.mark("shutdown");
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
    })
    .await
    .expect("four paced redials fit within one rolling window");
}
