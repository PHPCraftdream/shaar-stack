#![forbid(unsafe_code)]

//! Shared fixtures for the FLEX-L4a control-channel tests: real iroh
//! endpoints on loopback, a harness accept loop that forwards every
//! [`Accepted`] to the test, and typed client dials and exchanges.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use crate::identity::{Identity, PeerKey};
use crate::network::{
    Accepted, AdmissionGate, AdmissionSlots, Allowlist, Answer, CONTROL_ALPN, ControlConnection,
    ControlContext, ControlSlots, Endpoint, FailureKind, Limits, NetworkError, Request,
    spawn_control,
};
use iroh::endpoint::{Connection, ConnectionError, VarInt};
use iroh::{EndpointAddr, TransportAddr};

/// Whether the error is a protocol/capacity refusal (close code 2), never a
/// membership refusal (close code 1).
fn is_protocol_refusal(error: &NetworkError) -> bool {
    matches!(
        error,
        NetworkError::Protocol
            | NetworkError::Closed
            | NetworkError::Connect {
                kind: FailureKind::Closed
            }
            | NetworkError::Handshake {
                kind: FailureKind::Closed
            }
    )
}

pub(super) const WAIT: Duration = Duration::from_secs(30);

mod access;
mod exchange;
mod native;
mod rotating;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback bind address")
}

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PeerKey {
    PeerKey::of(&identity(seed))
}

fn context() -> ControlContext {
    ControlContext::new(ControlSlots::of(), AdmissionGate::new())
}

async fn bind(seed: u8, allowed: &[PeerKey], sessions: usize) -> Endpoint {
    Endpoint::bind(
        &identity(seed),
        loopback(),
        Allowlist::new(allowed).expect("allowlist builds"),
        Limits::new(sessions).expect("limits build"),
    )
    .await
    .expect("endpoint binds")
}

/// The server side of one control fixture: its accept loop forwards every
/// accepted connection to the test and stops on the shared stop signal.
struct Harness {
    address: SocketAddr,
    key: PeerKey,
    slots: AdmissionSlots,
    events: mpsc::UnboundedReceiver<Accepted>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Harness {
    fn start(mut endpoint: Endpoint) -> Self {
        let address = endpoint.local_addr();
        let key = endpoint.id();
        let slots = endpoint.admission_slots();
        let (events_tx, events) = mpsc::unbounded_channel();
        let (stop, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = super::wait_stopped(&mut stop_rx) => break,
                    accepted = endpoint.accept_any() => match accepted {
                        Ok(accepted) => {
                            let _ = events_tx.send(accepted);
                        }
                        Err(NetworkError::Closed) => break,
                        Err(_) => {}
                    },
                }
            }
            endpoint.close().await;
        });
        Self {
            address,
            key,
            slots,
            events,
            stop,
            task,
        }
    }

    /// Signals stop and joins the accept loop. The `stop` sender lives until
    /// here, so every subscribed serve task keeps its stop source.
    async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = timeout(WAIT, self.task).await;
    }
}

async fn next_accepted(harness: &mut Harness) -> Accepted {
    timeout(WAIT, harness.events.recv())
        .await
        .expect("an accepted connection arrives in time")
        .expect("the accept channel stays open")
}

async fn next_control(harness: &mut Harness) -> ControlConnection {
    match next_accepted(harness).await {
        Accepted::Control(control) => control,
        Accepted::Data(_) => panic!("expected a control connection"),
    }
}

/// Dials the control ALPN of `peer` on a raw client endpoint and completes
/// the handshake, mapping every failure to the typed network error.
async fn dial_control(client: &Endpoint, peer: PeerKey, address: SocketAddr) -> Connection {
    let remote = EndpointAddr::from_parts(peer.to_iroh(), [TransportAddr::Ip(address)]);
    let dial = client
        .raw_endpoint()
        .connect_with_opts(remote, CONTROL_ALPN, Default::default());
    let connecting = timeout(WAIT, dial)
        .await
        .expect("the control dial resolves in time")
        .map_err(|error| NetworkError::from_connect(error.into()))
        .expect("the control dial succeeds");
    timeout(WAIT, connecting)
        .await
        .expect("the control handshake resolves in time")
        .map_err(NetworkError::from_handshake)
        .expect("the control handshake succeeds")
}

/// One full client-side control exchange against the harness server, bounded.
async fn exchange_control(
    client: &Endpoint,
    peer: PeerKey,
    address: SocketAddr,
    request: &Request,
) -> Result<Answer, NetworkError> {
    timeout(
        WAIT,
        super::exchange(
            client.raw_endpoint(),
            peer,
            TransportAddr::Ip(address),
            request,
        ),
    )
    .await
    .expect("the control exchange resolves in time")
}

/// Serves the next control connection on the harness stop signal; the harness keeps the
/// sender alive until `shutdown`, so the serve task stays parked for requests.
async fn serve_next(harness: &mut Harness, tasks: &mut tokio::task::JoinSet<()>) {
    let control = next_control(harness).await;
    super::spawn_control(tasks, control, harness.stop.subscribe());
}

/// Joins every task of the set; each must have finished without panicking.
async fn join_tasks(tasks: &mut tokio::task::JoinSet<()>) {
    timeout(WAIT, async {
        while let Some(outcome) = tasks.join_next().await {
            outcome.expect("the control task joins without panicking");
        }
    })
    .await
    .expect("the control tasks drain in time");
}

/// Asserts the connection was closed by the peer with the expected
/// application close code.
async fn assert_closed_with_code(connection: &Connection, code: u32) {
    let reason = timeout(WAIT, connection.closed())
        .await
        .expect("the close reason arrives in time");
    match reason {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, VarInt::from_u32(code), "close code");
        }
        other => panic!("expected an application close {code}: {other:?}"),
    }
}

/// A reader that yields one prefix byte and then goes silent forever: the
/// fixture of a stalled contact at the read bound.
pub(super) struct Stalled {
    pub(super) prefix: [u8; 2],
    pub(super) read_prefix: bool,
}

impl AsyncRead for Stalled {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_prefix {
            self.read_prefix = true;
            buf.put_slice(&self.prefix[..1]);
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}
