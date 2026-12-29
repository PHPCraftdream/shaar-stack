//! The FLEX-L4a control channel: admission of one control connection per
//! contact, its serve loop and the client-side exchange.
//!
//! A control connection is admitted only for an Active allowlisted contact
//! while the admission gate is open, and only while one of a fixed handful of
//! control slots is free. The serve loop answers exactly one framed request
//! (see [`wire`]) and never reads a second frame; the gate and the contact are
//! checked again before the answer. The admission gate moved
//! here from the startup dispatch ingress: it is now shared by the session
//! ingress and this channel.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, VarInt};
use iroh::{Endpoint, EndpointAddr, TransportAddr};
use tokio::io::AsyncRead;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;

use super::{ACCESS_DENIED, ControlLease};
use crate::identity::PeerKey;
use crate::network::admission::hit::HitEndpoint;
use crate::network::admission::policy::Refusal;
use crate::network::{Allowlist, CONTROL_ALPN, NetworkError, RefusalLines, Session, observe};

mod offer;
mod outer;
mod rotation;
mod wire;

pub(crate) use offer::{ControlPort, Offer, OfferFailure};
pub(crate) use outer::OuterAnswer;
pub(in crate::network) use rotation::Rotations;
pub(crate) use rotation::{Confirmation, Flight};
pub use rotation::{RotationOffer, RotationOfferError, RotationPhase};
pub(crate) use wire::{Acceptance, Answer, ReadError, Request};

#[cfg(test)]
mod tests;

/// The answer of one control request, ready once the desk has decided it.
pub(crate) type AnswerFuture<'a> = Pin<Box<dyn Future<Output = Answer> + Send + 'a>>;

/// Resolves when the asking connection is gone.
pub(crate) type Gone<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// The one bound of a Server's control refusal lines, shared by its endpoints and control
/// tasks. The lock covers the count alone: the application's sink is called after it is
/// released, so a slow sink stalls only the caller.
#[derive(Clone)]
struct Refusals(Arc<Mutex<RefusalLines>>);

impl Default for Refusals {
    fn default() -> Self {
        let lines = RefusalLines::of("control refusal");
        Self(Arc::new(Mutex::new(lines)))
    }
}

impl Refusals {
    fn lines(&self) -> MutexGuard<'_, RefusalLines> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note(&self, line: &str) {
        let (due, print) = self.lines().admit(Instant::now());
        if let Some(due) = due {
            observe::emit_str(&due);
        }
        if print {
            observe::emit_str(line);
        }
    }

    fn flush(&self) {
        let due = self.lines().take_count();
        if let Some(due) = due {
            observe::emit_str(&due);
        }
    }
}

/// What the control requests of one Server are answered from; `peer` is TLS-authenticated.
/// A request that only waits for another one of the same contact ends with `gone`, so a
/// contact that reconnects holds no control slot for its closed connections.
pub(crate) trait RotationAnswers: Send + Sync {
    fn answer<'a>(&'a self, peer: PeerKey, request: Request, gone: Gone<'a>) -> AnswerFuture<'a>;
}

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
    open: Arc<watch::Sender<bool>>,
}

impl AdmissionGate {
    /// A gate that admits new sessions.
    pub(crate) fn new() -> Self {
        Self {
            open: Arc::new(watch::Sender::new(true)),
        }
    }

    /// A gate closed at birth: refuses new sessions until it is opened.
    pub(crate) fn closed() -> Self {
        Self {
            open: Arc::new(watch::Sender::new(false)),
        }
    }

    /// Closes admission of new sessions; idempotent.
    pub(crate) fn close(&self) {
        self.open.send_replace(false);
    }

    /// Reopens admission of new sessions; idempotent.
    pub(crate) fn open(&self) {
        self.open.send_replace(true);
    }

    /// Whether new sessions are currently admitted.
    pub(crate) fn is_open(&self) -> bool {
        *self.open.borrow()
    }

    /// Marked at every close and open, for what runs only while the gate is open.
    pub(crate) fn changes(&self) -> watch::Receiver<bool> {
        self.open.subscribe()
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

/// The shared control-channel state of one endpoint: its slot pool, the
/// admission gate and the rotation desk of its Server.
#[derive(Clone)]
pub(crate) struct ControlContext {
    slots: ControlSlots,
    gate: AdmissionGate,
    desk: Option<Arc<dyn RotationAnswers>>,
    refusals: Refusals,
}

impl ControlContext {
    pub(crate) fn new(slots: ControlSlots, gate: AdmissionGate) -> Self {
        Self {
            slots,
            gate,
            desk: None,
            refusals: Refusals::default(),
        }
    }

    /// Reports the refusal lines that the bound held back.
    pub(crate) fn flush_refusals(&self) {
        self.refusals.flush();
    }

    /// Answers from `desk`; without one no contact has a rotation.
    pub(crate) fn with_desk(mut self, desk: Option<Arc<dyn RotationAnswers>>) -> Self {
        self.desk = desk;
        self
    }

    /// Whether at least one control slot is free right now.
    pub(crate) fn has_capacity(&self) -> bool {
        self.slots.has_capacity()
    }

    /// The admission gate of this Server.
    pub(crate) fn gate(&self) -> AdmissionGate {
        self.gate.clone()
    }
}

/// One admitted control connection: it holds its control slot for its whole
/// life and closes on drop, ending its attached hit endpoint (if any) the way
/// a hit session does.
pub(crate) struct ControlConnection {
    connection: Connection,
    contact: Contact,
    _lease: ControlLease,
    owner: Option<HitEndpoint>,
    _permit: OwnedSemaphorePermit,
}

/// Who one control connection talks to and what decides its answer.
struct Contact {
    peer: PeerKey,
    gate: AdmissionGate,
    allowlist: Allowlist,
    desk: Option<Arc<dyn RotationAnswers>>,
    refusals: Refusals,
}

impl Contact {
    /// Whether an answer is still due: the gate is open and the key still Active. A
    /// moved contact stays Active here.
    fn still_admitted(&self) -> bool {
        self.gate.is_open() && self.allowlist.contains(&self.peer)
    }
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
        let asked = super::closed_here(&self.connection);
        self.connection.close(VarInt::from_u32(0), b"");
        // As the end of a hit session: a close that the program asked for leaves first.
        if let Some(owner) = self.owner.take() {
            if asked {
                owner.close_after_own_close();
            } else {
                owner.close_in_background();
            }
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
        control.refusals.note("shaar: control refused (gate)");
        connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
        return Err(NetworkError::AccessDenied);
    }
    let Ok(permit) = control.slots.try_admit() else {
        control.refusals.note("shaar: control refused (capacity)");
        connection.close(VarInt::from_u32(PROTOCOL_CLOSE_CODE), b"");
        return Err(NetworkError::Capacity);
    };
    match allowlist.register_control(peer, connection.clone()) {
        Ok(lease) => Ok(ControlConnection {
            connection,
            contact: Contact {
                peer,
                gate: control.gate.clone(),
                allowlist: allowlist.clone(),
                desk: control.desk.clone(),
                refusals: control.refusals.clone(),
            },
            _lease: lease,
            owner: None,
            _permit: permit,
        }),
        Err(Refusal::Inactive) => {
            drop(permit);
            control.refusals.note("shaar: control refused (gate)");
            connection.close(VarInt::from_u32(ACCESS_DENIED), b"");
            Err(NetworkError::AccessDenied)
        }
        Err(Refusal::Full) => {
            drop(permit);
            control.refusals.note("shaar: control refused (capacity)");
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
        () = serve_exchange(&control.connection, &control.contact) => {}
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
async fn serve_exchange(connection: &Connection, contact: &Contact) {
    let refuse = |code: u32, line: &str| {
        contact.refusals.note(line);
        connection.close(VarInt::from_u32(code), b"");
    };
    let (mut send, _recv, request) = match receive_request(connection.accept_bi()).await {
        Ok(received) => received,
        Err(ReadFailure::Bound) => {
            return refuse(PROTOCOL_CLOSE_CODE, "shaar: control refused (read bound)");
        }
        Err(_) => return refuse(PROTOCOL_CLOSE_CODE, "shaar: control refused (malformed)"),
    };
    // A pause or a removal since the admission: no answer and no confirmation hook.
    if !contact.still_admitted() {
        return refuse(ACCESS_DENIED, "shaar: control refused (gate)");
    }
    let answer = match request {
        Request::AskAddress => {
            outer::selected_ip(connection).map_or(Answer::Refused, Answer::Address)
        }
        request => match &contact.desk {
            Some(desk) => {
                let gone = Box::pin(async {
                    connection.closed().await;
                });
                desk.answer(contact.peer, request, gone).await
            }
            None => answer_without_desk(&request),
        },
    };
    // The hook takes time: check again.
    if !contact.still_admitted() {
        return refuse(ACCESS_DENIED, "shaar: control refused (gate)");
    }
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
    match answer {
        Answer::Proof(_) => observe::emit_str("shaar: control proof issued"),
        Answer::Accepted => observe::emit_str("shaar: control accepted"),
        Answer::Stale => contact.refusals.note("shaar: control stale"),
        Answer::Refused => contact.refusals.note("shaar: control acceptance refused"),
        Answer::NoRotation | Answer::WindowClosed | Answer::Address(_) => {}
    }
    let _ = tokio::time::timeout(CLOSE_WAIT, connection.closed()).await;
    connection.close(VarInt::from_u32(0), b"");
}

/// Without a desk no contact has a rotation.
fn answer_without_desk(request: &Request) -> Answer {
    match request {
        Request::AskProof => Answer::NoRotation,
        Request::Accept(_) => Answer::Stale,
        Request::AskAddress => Answer::Refused,
    }
}

/// Why one bounded request read failed.
#[derive(Debug, PartialEq, Eq)]
enum ReadFailure {
    Malformed,
    Oversize,
    Bound,
}

/// The request stream and its one frame under ONE [`READ_BOUND`]; a silent or a slow
/// peer is cut, freeing its control slot.
async fn receive_request<S, R, E>(
    accept: impl Future<Output = Result<(S, R), E>>,
) -> Result<(S, R, Request), ReadFailure>
where
    R: AsyncRead + Unpin,
{
    let received = tokio::time::timeout(READ_BOUND, async {
        let (send, mut recv) = accept.await.map_err(|_| ReadFailure::Malformed)?;
        match wire::read_request_frame(&mut recv).await {
            Ok(request) => Ok((send, recv, request)),
            Err(ReadError::Oversize) => Err(ReadFailure::Oversize),
            Err(ReadError::Malformed) => Err(ReadFailure::Malformed),
        }
    })
    .await;
    received.unwrap_or(Err(ReadFailure::Bound))
}

/// [`receive_request`] over a stream that is already open.
#[cfg(test)]
async fn read_request_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Request, ReadFailure> {
    let open = std::future::ready(Ok::<_, ()>(((), reader)));
    receive_request(open).await.map(|(_, _, request)| request)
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
