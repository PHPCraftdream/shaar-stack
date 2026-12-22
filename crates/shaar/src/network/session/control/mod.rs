//! The FLEX-L4a control channel: admission of one control connection per
//! contact, its serve loop and the client-side exchange.
//!
//! A control connection is admitted only for an Active allowlisted contact
//! while the admission gate is open, and only while one of a fixed handful of
//! control slots is free. The serve loop answers exactly one framed request
//! (see [`wire`]) and never reads a second frame. The admission gate moved
//! here from the startup dispatch ingress: it is now shared by the session
//! ingress and this channel.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, VarInt};
use iroh::{Endpoint, EndpointAddr, TransportAddr};
use tokio::io::AsyncRead;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use super::{ACCESS_DENIED, ControlLease};
use crate::identity::PeerKey;
use crate::network::admission::hit::HitEndpoint;
use crate::network::admission::policy::Refusal;
use crate::network::{Allowlist, CONTROL_ALPN, NetworkError, Session, observe};

mod offer;
mod wire;

pub(crate) use offer::{ControlPort, Offer, OfferFailure};
#[cfg(test)]
pub(crate) use wire::Acceptance;
pub(crate) use wire::{Answer, ReadError, Request};

#[cfg(test)]
mod tests;

/// The QUIC application close code for protocol-level refusals.
pub(crate) const PROTOCOL_CLOSE_CODE: u32 = 2;
/// How long any single control read or write may take.
pub(crate) const READ_BOUND: Duration = Duration::from_secs(5);
/// How long the server waits for its close frame to drain after an answer.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// How many control connections one endpoint serves concurrently.
const CONTROL_SLOTS: usize = 4;

/// Transport connections of one endpoint beside those of its data sessions: every control
/// slot and as many closed control connections that still drain. Without it the short
/// control exchanges would use up the connections of the sessions, and the reverse.
pub(crate) const CONTROL_CONNECTIONS: usize = 2 * CONTROL_SLOTS;

/// Crate-private admission gate of one Server: open by default. Closing it
/// refuses NEW sessions and control connections with the same application
/// close code an unknown key gets, while every already admitted session keeps
/// running.
#[derive(Clone)]
pub(crate) struct AdmissionGate {
    open: Arc<AtomicBool>,
}

impl AdmissionGate {
    /// A gate that admits new sessions.
    pub(crate) fn new() -> Self {
        Self {
            open: Arc::new(AtomicBool::new(true)),
        }
    }

    /// A gate closed at birth: refuses new sessions until it is opened.
    pub(crate) fn closed() -> Self {
        Self {
            open: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Closes admission of new sessions; idempotent.
    pub(crate) fn close(&self) {
        self.open.store(false, Ordering::Release);
    }

    /// Reopens admission of new sessions; idempotent.
    pub(crate) fn open(&self) {
        self.open.store(true, Ordering::Release);
    }

    /// Whether new sessions are currently admitted.
    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }
}

impl Default for AdmissionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for AdmissionGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdmissionGate(..)")
    }
}

/// The fixed pool of control-connection slots: non-queued, so a saturated
/// channel refuses instead of building a waiter queue.
#[derive(Clone)]
pub(crate) struct ControlSlots(Arc<Semaphore>);

impl ControlSlots {
    /// One fresh pool of [`CONTROL_SLOTS`] permits.
    pub(crate) fn of() -> Self {
        Self(Arc::new(Semaphore::new(CONTROL_SLOTS)))
    }

    /// Takes one slot without waiting; `Err(())` when the channel is full.
    fn try_admit(&self) -> Result<OwnedSemaphorePermit, ()> {
        Arc::clone(&self.0).try_acquire_owned().map_err(|_| ())
    }

    /// Whether at least one control slot is free right now.
    pub(crate) fn has_capacity(&self) -> bool {
        self.0.available_permits() > 0
    }
}

/// The shared control-channel state of one endpoint: its slot pool and the
/// admission gate.
#[derive(Clone)]
pub(crate) struct ControlContext {
    slots: ControlSlots,
    gate: AdmissionGate,
}

impl ControlContext {
    pub(crate) fn new(slots: ControlSlots, gate: AdmissionGate) -> Self {
        Self { slots, gate }
    }

    /// Whether at least one control slot is free right now.
    pub(crate) fn has_capacity(&self) -> bool {
        self.slots.has_capacity()
    }
}

/// One admitted control connection: it holds its control slot for its whole
/// life and closes on drop, ending its attached hit endpoint (if any) the way
/// a hit session does.
pub(crate) struct ControlConnection {
    connection: Connection,
    _lease: ControlLease,
    owner: Option<HitEndpoint>,
    _permit: OwnedSemaphorePermit,
}

impl ControlConnection {
    /// Attaches the hit endpoint that owns this control connection's socket,
    /// mirroring a hit session.
    pub(crate) fn attach_owner(&mut self, owner: HitEndpoint) {
        self.owner = Some(owner);
    }
}

impl Drop for ControlConnection {
    fn drop(&mut self) {
        self.connection.close(VarInt::from_u32(0), b"");
        // After the close, so that its frame goes out before the endpoint
        // drains and lets go of the hit socket.
        if let Some(owner) = self.owner.take() {
            owner.close_in_background();
        }
    }
}

/// What one inbound connection turned out to be: a data session or a control
/// connection.
pub(crate) enum Accepted {
    Data(Session),
    Control(ControlConnection),
}

impl Accepted {
    /// Consumes the accepted connection: data sessions come back for the
    /// normal serving path; a control connection is refused here with the
    /// protocol close code, because the data serving path cannot carry it.
    pub(crate) fn into_data_or_refuse(self) -> Result<Session, NetworkError> {
        match self {
            Self::Data(session) => Ok(session),
            Self::Control(control) => {
                control
                    .connection
                    .close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
                Err(NetworkError::Protocol)
            }
        }
    }
}

/// Admits one control connection under the shared gate, slot pool and live
/// table. Refusals are logged without key material and closed with the
/// protocol close code (2) for state/capacity problems and the access-denied
/// code (1) for identity and gate problems.
pub(crate) fn classify_control(
    connection: Connection,
    peer: PeerKey,
    own: PeerKey,
    allowlist: &Allowlist,
    control: Option<&ControlContext>,
) -> Result<ControlConnection, NetworkError> {
    let Some(control) = control else {
        connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
        return Err(NetworkError::Protocol);
    };
    if peer == own || !control.gate.is_open() {
        observe::emit_str("shaar: control refused (gate)");
        connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
        return Err(NetworkError::AccessDenied);
    }
    let Ok(permit) = control.slots.try_admit() else {
        observe::emit_str("shaar: control refused (capacity)");
        connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
        return Err(NetworkError::Capacity);
    };
    match allowlist.register_control(peer, connection.clone()) {
        Ok(lease) => Ok(ControlConnection {
            connection,
            _lease: lease,
            owner: None,
            _permit: permit,
        }),
        Err(Refusal::Inactive) => {
            drop(permit);
            observe::emit_str("shaar: control refused (gate)");
            connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
            Err(NetworkError::AccessDenied)
        }
        Err(Refusal::Full) => {
            drop(permit);
            observe::emit_str("shaar: control refused (capacity)");
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            Err(NetworkError::Capacity)
        }
    }
}

/// Serves one control connection until the stop signal fires. Dropping the
/// connection closes it.
pub(crate) async fn serve_control(control: ControlConnection, mut stop: watch::Receiver<bool>) {
    tokio::select! {
        biased;
        () = wait_stopped(&mut stop) => {
            control.connection.close(VarInt::from_u32(0), b"");
        }
        () = serve_exchange(&control.connection) => {}
    }
}

/// Resolves when the watch channel reports stopped.
async fn wait_stopped(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow_and_update() {
        return;
    }
    let _ = stop.changed().await;
}

/// The one-request serve loop: bound every I/O step, answer once, never read a
/// second frame.
async fn serve_exchange(connection: &Connection) {
    let opened = match tokio::time::timeout(READ_BOUND, connection.accept_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(_)) => {
            observe::emit_str("shaar: control refused (malformed)");
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            return;
        }
        Err(_elapsed) => {
            observe::emit_str("shaar: control refused (read bound)");
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            return;
        }
    };
    let (mut send, mut recv) = opened;
    let request = match read_request_bounded(&mut recv).await {
        Ok(request) => request,
        Err(ReadFailure::Bound) => {
            observe::emit_str("shaar: control refused (read bound)");
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            return;
        }
        Err(_) => {
            observe::emit_str("shaar: control refused (malformed)");
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            return;
        }
    };
    let answer = answer_for(&request);
    let written = tokio::time::timeout(READ_BOUND, async {
        let (frame, length) = wire::encode_answer(&answer);
        send.write_all(&frame[..length]).await.map_err(|_| ())?;
        send.finish().map_err(|_| ())?;
        Ok::<(), ()>(())
    })
    .await;
    match written {
        Ok(Ok(())) => {}
        _ => {
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            return;
        }
    }
    if matches!(answer, Answer::Stale) {
        observe::emit_str("shaar: control stale");
    }
    let _ = tokio::time::timeout(CLOSE_WAIT, connection.closed()).await;
    connection.close(VarInt::from_u32(0), b"");
}

/// The L4a answer: a contact without a rotation gets `NoRotation` for a proof
/// ask, and `Stale` for an acceptance (L4b verifies the signed acceptance).
fn answer_for(request: &Request) -> Answer {
    match request {
        Request::AskProof => Answer::NoRotation,
        Request::Accept(acceptance) => {
            let _ = (acceptance.rotation_id, acceptance.new, acceptance.signature);
            Answer::Stale
        }
    }
}

/// Why one bounded request read failed.
#[derive(Debug, PartialEq, Eq)]
enum ReadFailure {
    Malformed,
    Oversize,
    Bound,
}

/// One request read under the [`READ_BOUND`]; a silent peer is cut, freeing
/// its control slot.
async fn read_request_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Request, ReadFailure> {
    match tokio::time::timeout(READ_BOUND, wire::read_request_frame(reader)).await {
        Ok(Ok(request)) => Ok(request),
        Ok(Err(ReadError::Oversize)) => Err(ReadFailure::Oversize),
        Ok(Err(ReadError::Malformed)) => Err(ReadFailure::Malformed),
        Err(_elapsed) => Err(ReadFailure::Bound),
    }
}

/// Spawns the serve task of one control connection and takes the finished ones out of the
/// set: the slots bound the live tasks, and so the set, however many exchanges a Server serves.
pub(crate) fn spawn_control(
    tasks: &mut tokio::task::JoinSet<()>,
    control: ControlConnection,
    stop: watch::Receiver<bool>,
) {
    while tasks.try_join_next().is_some() {}
    tasks.spawn(observe::SinkContext::capture().wrap_worker(serve_control(control, stop)));
}

/// Maps a locally observed close reason to the typed error a client sees.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the control client exchange is wired by L4c and exercised by the control tests"
    )
)]
pub(crate) async fn exchange_on(
    connection: &Connection,
    request: &Request,
) -> Result<Answer, NetworkError> {
    let closed = || match connection.close_reason() {
        Some(ConnectionError::ApplicationClosed(reason))
            if reason.error_code == VarInt::from_u32(ACCESS_DENIED) =>
        {
            Some(NetworkError::AccessDenied)
        }
        Some(ConnectionError::ApplicationClosed(_)) => Some(NetworkError::Protocol),
        Some(ConnectionError::TimedOut) => Some(NetworkError::Deadline),
        _ => None,
    };
    let answer = tokio::time::timeout(READ_BOUND, async {
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|_| closed().unwrap_or(NetworkError::Closed))?;
        let (frame, length) = wire::encode_request(request);
        send.write_all(&frame[..length])
            .await
            .map_err(|_| closed().unwrap_or(NetworkError::Protocol))?;
        send.finish()
            .map_err(|_| closed().unwrap_or(NetworkError::Protocol))?;
        wire::read_answer_frame(&mut recv)
            .await
            .map_err(|_| closed().unwrap_or(NetworkError::Protocol))
    })
    .await;
    match answer {
        Ok(Ok(answer)) => {
            connection.close(VarInt::from_u32(0), b"");
            Ok(answer)
        }
        Ok(Err(error)) => {
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            Err(error)
        }
        Err(_elapsed) => {
            connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
            Err(closed().unwrap_or(NetworkError::Deadline))
        }
    }
}

/// Maps a failed raw dial, preserving the two control-channel refusal codes.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the control client exchange is wired by L4c and exercised by the control tests"
    )
)]
fn connect_failure(error: iroh::endpoint::ConnectError) -> NetworkError {
    use iroh::endpoint::{ConnectError, ConnectingError, ConnectionError};
    let closed = match &error {
        ConnectError::Connection { source, .. } => Some(source),
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        } => Some(source),
        _ => None,
    };
    match closed {
        Some(ConnectionError::ApplicationClosed(close))
            if close.error_code == VarInt::from_u32(ACCESS_DENIED) =>
        {
            return NetworkError::AccessDenied;
        }
        Some(ConnectionError::ApplicationClosed(close))
            if close.error_code == VarInt::from_u32(PROTOCOL_CLOSE_CODE) =>
        {
            return NetworkError::Protocol;
        }
        _ => {}
    }
    NetworkError::from_connect(error)
}

/// Maps a failed handshake completion, preserving the two control refusal codes.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the control client exchange is wired by L4c and exercised by the control tests"
    )
)]
fn handshake_failure(error: iroh::endpoint::ConnectingError) -> NetworkError {
    use iroh::endpoint::{ConnectingError, ConnectionError};
    match &error {
        ConnectingError::ConnectionError {
            source: ConnectionError::ApplicationClosed(close),
            ..
        } if close.error_code == VarInt::from_u32(ACCESS_DENIED) => {
            return NetworkError::AccessDenied;
        }
        ConnectingError::ConnectionError {
            source: ConnectionError::ApplicationClosed(close),
            ..
        } if close.error_code == VarInt::from_u32(PROTOCOL_CLOSE_CODE) => {
            return NetworkError::Protocol;
        }
        _ => {}
    }
    NetworkError::from_handshake(error)
}

/// Dials one peer over the control ALPN and runs one exchange.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the control client exchange is wired by L4c and exercised by the control tests"
    )
)]
pub(crate) async fn exchange(
    endpoint: &Endpoint,
    peer: PeerKey,
    transport: TransportAddr,
    request: &Request,
) -> Result<Answer, NetworkError> {
    let remote = EndpointAddr::from_parts(peer.to_iroh(), [transport]);
    let dial = endpoint.connect_with_opts(remote, CONTROL_ALPN, Default::default());
    let connecting = match tokio::time::timeout(Duration::from_secs(10), dial).await {
        Ok(Ok(connecting)) => connecting,
        Ok(Err(error)) => return Err(connect_failure(error.into())),
        Err(_elapsed) => return Err(NetworkError::Deadline),
    };
    let connection = match tokio::time::timeout(Duration::from_secs(10), connecting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) => return Err(handshake_failure(error)),
        Err(_elapsed) => return Err(NetworkError::Deadline),
    };
    if connection.alpn() != CONTROL_ALPN {
        connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
        return Err(NetworkError::Protocol);
    }
    if PeerKey::from_iroh(connection.remote_id()) != peer {
        connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
        return Err(NetworkError::PeerMismatch);
    }
    exchange_on(&connection, request).await
}
