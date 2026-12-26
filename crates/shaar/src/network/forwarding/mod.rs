#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::{
    error::Error,
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    num::NonZeroU64,
    pin::Pin,
    sync::Arc,
    sync::atomic::{AtomicBool, Ordering},
};

use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use tokio::{
    net::TcpStream,
    sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot},
    task::{JoinError, JoinSet},
};

use super::{STREAM_LIMIT, Session};
use crate::network::observe::SinkContext;
use crate::startup::facade::WorkLane;
use crate::{
    identity::PeerKey,
    network::admission::budget::{Admission, Budget, BudgetError, ChargeGuard},
    path::PathKind,
};

pub mod observe;
mod protocol;
mod pump;
mod service;

pub use pump::ForwardStats;
pub use pump::framed::{
    DEFAULT_MAX_FRAME, FrameError, FrameReader, FrameWriter, Framed, SendStart,
};
pub use service::ServiceStream;

/// One forwarding input of a serve worker: an accepted local TCP stream, or a
/// tracked SDK open whose caller waits for `(stream, path)` on a fresh
/// oneshot once `protocol::open` succeeds.
pub(crate) enum LocalForward {
    Tcp(TcpStream),
    Tracked {
        kind: PathKind,
        reply: oneshot::Sender<Result<(ServiceStream, PathKind), ForwardError>>,
    },
}

#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod tests;

/// What a serve worker task returns.
pub(super) type WorkerResult = Result<ForwardStats, ForwardError>;

/// Terminal worker counts; counters saturate at u64::MAX.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ServeReport {
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    /// Sums over fully completed streams only (from_peer at the server = bytes
    /// received from the peer; to_peer = bytes sent to the peer); cancelled or
    /// failed streams contribute nothing.
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl ServeReport {
    fn record(
        &mut self,
        result: Result<Result<ForwardStats, ForwardError>, JoinError>,
    ) -> Result<(), ForwardError> {
        match result {
            Ok(Ok(stats)) => {
                self.completed = self.completed.saturating_add(1);
                self.bytes_in = self.bytes_in.saturating_add(stats.from_peer);
                self.bytes_out = self.bytes_out.saturating_add(stats.to_peer);
            }
            Ok(Err(_)) => self.failed = self.failed.saturating_add(1),
            Err(error) if error.is_cancelled() => self.cancelled = self.cancelled.saturating_add(1),
            Err(_) => return Err(ForwardError::TaskFailure),
        }
        Ok(())
    }

    /// A worker joined after `stop`: an error the stop's own teardown caused is a cancel.
    fn record_stopped(
        &mut self,
        result: Result<Result<ForwardStats, ForwardError>, JoinError>,
    ) -> Result<(), ForwardError> {
        match result {
            Ok(Err(_)) => self.cancelled = self.cancelled.saturating_add(1),
            other => return self.record(other),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForwardError {
    InvalidTarget,
    Capacity,
    AccessDenied,
    PathUnavailable,
    /// The peer's application-level close of the whole session — a clean end,
    /// never a path failure.
    PeerClosed,
    TargetUnavailable,
    Protocol,
    Deadline,
    StreamReset,
    TaskFailure,
    /// The peer's stream budget refused a valid OPEN (wire status `3`); the
    /// refusal is a typed outcome, never a path failure or a protocol error.
    LimitReached,
    /// An ordinary local I/O failure, reduced to its standard kind; the
    /// underlying error value is never retained.
    Io(io::ErrorKind),
}

impl ForwardError {
    fn classify_open_error(
        error: Self,
        close_reason: impl FnOnce() -> Option<iroh::endpoint::ConnectionError>,
    ) -> Self {
        match error {
            Self::TargetUnavailable | Self::LimitReached => error,
            error => close_reason().map_or(error, Self::from_connection_error),
        }
    }

    pub(super) fn from_io(error: io::Error) -> Self {
        use iroh::endpoint::{ReadError, WriteError};
        let source = error.get_ref();
        if let Some(ReadError::ConnectionLost(reason)) =
            source.and_then(|source| source.downcast_ref())
        {
            return Self::connection(reason);
        }
        if let Some(WriteError::ConnectionLost(reason)) =
            source.and_then(|source| source.downcast_ref())
        {
            return Self::connection(reason);
        }
        if matches!(
            source.and_then(|source| source.downcast_ref::<ReadError>()),
            Some(ReadError::Reset(_))
        ) || matches!(
            source.and_then(|source| source.downcast_ref::<WriteError>()),
            Some(WriteError::Stopped(_))
        ) {
            return Self::StreamReset;
        }
        Self::Io(error.kind())
    }

    /// Classifies a QUIC-level connection close. Only an access-denied close is
    /// an access failure; any other application close is a clean peer end; the
    /// rest (locally closed, transport errors, timeouts) are path failures.
    pub(super) fn from_connection_error(reason: iroh::endpoint::ConnectionError) -> Self {
        use iroh::endpoint::{ConnectionError, VarInt};
        match reason {
            ConnectionError::ApplicationClosed(reason)
                if reason.error_code
                    == VarInt::from_u32(crate::network::session::ACCESS_DENIED) =>
            {
                Self::AccessDenied
            }
            ConnectionError::ApplicationClosed(_) => Self::PeerClosed,
            _ => Self::PathUnavailable,
        }
    }

    fn connection(reason: &iroh::endpoint::ConnectionError) -> Self {
        Self::from_connection_error(reason.clone())
    }
}

impl fmt::Display for ForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity => f.write_str("forwarding stream limit reached"),
            Self::InvalidTarget => f.write_str("target must be a nonzero loopback TCP address"),
            Self::AccessDenied => f.write_str("peer access denied"),
            Self::PathUnavailable => f.write_str("QUIC connection is unavailable"),
            Self::PeerClosed => f.write_str("peer closed the session"),
            Self::TargetUnavailable => f.write_str("target TCP connection failed"),
            Self::Protocol => f.write_str("invalid forwarding request or status"),
            Self::Deadline => f.write_str("forwarding setup deadline exceeded"),
            Self::StreamReset => f.write_str("forwarding stream was reset"),
            Self::TaskFailure => f.write_str("forwarding worker did not complete normally"),
            Self::LimitReached => f.write_str("peer forwarding budget refused this stream"),
            Self::Io(_) => f.write_str("forwarding I/O failed"),
        }
    }
}

impl Error for ForwardError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        // Only the standard kind is retained; there is never a source.
        None
    }
}

struct CloseOnExit<'a>(&'a Connection);

impl Drop for CloseOnExit<'_> {
    fn drop(&mut self) {
        self.0.close(VarInt::from_u32(0), b"");
    }
}

/// Setup future of one gated or ungated worker: consumes the stream with the
/// OPEN already read, performs the shape-specific setup (target connect or
/// admission ack) and returns the stream with its artifact.
type SetupFut<S> = Pin<Box<dyn Future<Output = Result<(pump::Stream, S), ForwardError>> + Send>>;

/// Long-lived body of one worker after a successful setup (pump or handler).
type RunFut = Pin<Box<dyn Future<Output = WorkerResult> + Send>>;

/// Builds one worker's setup stage; the worker itself always reads the OPEN.
/// The factory aliases keep the function signatures simple and carry the
/// `Send + Sync` bounds `JoinSet::spawn` needs.
type SetupFactory<S> = Arc<dyn Fn(pump::Stream) -> SetupFut<S> + Send + Sync>;
/// Builds one worker's long-lived body after a successful setup.
type RunFactory<S> = Arc<dyn Fn(pump::Stream, S) -> RunFut + Send + Sync>;

/// The server-side admission gate of one served session: the Server identity's
/// budget account plus the local service-slot semaphore.
#[derive(Clone)]
pub(crate) struct StreamGate {
    budget: Budget,
    key: [u8; 32],
    slots: Arc<Semaphore>,
    slow: Option<SlowPolicy>,
    /// Test-only shared slow-admission counter: incremented once per successful admission
    /// that is classified slow. Cloned gates share the same counter.
    #[cfg(test)]
    slow_admissions: Arc<AtomicUsize>,
}

#[derive(Clone, Copy, Debug)]
struct SlowPolicy {
    soft_threshold: u32,
    bytes_per_second: NonZeroU64,
}

impl SlowPolicy {
    fn new(soft_threshold: u32, bytes_per_second: NonZeroU64) -> Self {
        Self {
            soft_threshold,
            bytes_per_second,
        }
    }
}

impl StreamGate {
    /// Binds `budget` to the authenticated Server key with `STREAM_LIMIT`
    /// local service slots.
    pub(crate) fn new(budget: Budget, key: &PeerKey) -> Self {
        Self {
            budget,
            key: *key.as_bytes(),
            slots: Arc::new(Semaphore::new(usize::from(STREAM_LIMIT))),
            slow: None,
            #[cfg(test)]
            slow_admissions: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Configures the soft threshold and the byte rate of each paced stream;
    /// absent keeps every admitted stream unpaced.
    pub(crate) fn with_slow_policy(
        mut self,
        soft_threshold: u32,
        bytes_per_second: NonZeroU64,
    ) -> Self {
        self.slow = Some(SlowPolicy::new(soft_threshold, bytes_per_second));
        self
    }

    /// Test-only count of successful admissions classified slow; shared by cloned gates.
    #[cfg(test)]
    pub(crate) fn slow_admissions(&self) -> usize {
        self.slow_admissions.load(Ordering::Relaxed)
    }

    /// Charges one stream against the Server key's account. Every
    /// `BudgetError` (including `NotActive` and `NotRegistered`) is a refusal,
    /// never an admission.
    fn charge(&self) -> Result<(ChargeGuard, Admission), BudgetError> {
        self.budget.try_charge_counted(self.key)
    }

    /// Classifies an admission as slow exactly from the returned admission:
    /// live charges before this one at or above the soft threshold bounded by
    /// the hard quota. For an uncapped total the quota is the effective
    /// uncapped limit, so the threshold alone decides.
    fn slow_of(&self, policy: &SlowPolicy, admission: &Admission) -> Option<pump::Limiter> {
        let soft = policy.soft_threshold.min(admission.quota);
        if admission.before >= soft {
            Some(pump::Limiter::new(policy.bytes_per_second))
        } else {
            None
        }
    }

    /// The limiter of an admitted stream, or `None` when it runs at full rate. Tests also
    /// count every admission classified slow.
    fn limiter_for(&self, admission: &Admission) -> Option<pump::Limiter> {
        let limiter = self
            .slow
            .as_ref()
            .and_then(|policy| self.slow_of(policy, admission));
        #[cfg(test)]
        if limiter.is_some() {
            self.slow_admissions.fetch_add(1, Ordering::Relaxed);
        }
        limiter
    }
}

/// Takes one local service slot and charges the gate for `stream`. The charge
/// is attached to the stream, so it lives exactly as long as the stream (an
/// escaped handler handle keeps its share) and releases exactly once; the slot
/// is returned to the worker, which holds it for as long as it runs. A full
/// slot set refuses early only when the budget has no room (a read-only probe,
/// never a provisional charge another session could see), otherwise it waits
/// inside the caller's setup deadline and charges at the real admission: local
/// backpressure never surfaces as a false budget refusal.
async fn admit_to_service(
    gate: &StreamGate,
    stream: &mut pump::Stream,
) -> Result<OwnedSemaphorePermit, ForwardError> {
    let permit = match Arc::clone(&gate.slots).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            if !gate.budget.has_room(gate.key) {
                protocol::reject(stream, protocol::LIMIT_REACHED).await?;
                return Err(ForwardError::LimitReached);
            }
            match Arc::clone(&gate.slots).acquire_owned().await {
                Ok(permit) => permit,
                // The slot semaphore is never closed; a close would be a bug.
                Err(_) => return Err(ForwardError::TaskFailure),
            }
        }
    };
    match gate.charge() {
        Ok((charge, admission)) => {
            stream.service_charge = Some(charge);
            // The class derives exactly from the admission read inside the successful
            // charge's critical section; the limiter is built after the lock is released.
            stream.limiter = gate.limiter_for(&admission);
            Ok(permit)
        }
        Err(_) => {
            drop(permit);
            protocol::reject(stream, protocol::LIMIT_REACHED).await?;
            Err(ForwardError::LimitReached)
        }
    }
}

/// The single extra setup-only place: taken while all service slots are busy.
#[derive(Default)]
struct ExtraPlace {
    busy: AtomicBool,
    /// Wakes the serve loop, whose accept arm is off while the place is taken.
    freed: Notify,
}

/// Frees the single extra setup-only place: explicitly once the extra worker is
/// admitted as a service worker, and on every other end of the worker, panic
/// included, through `Drop`.
struct ExtraFlag(Option<Arc<ExtraPlace>>);

impl ExtraFlag {
    fn clear(&mut self) {
        if let Some(place) = self.0.take() {
            place.busy.store(false, Ordering::Relaxed);
            // Stored as a permit if the loop is not waiting now: never lost.
            place.freed.notify_one();
        }
    }
}

impl Drop for ExtraFlag {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Fixed-target setup shared by `serve` and `serve_gated`: connects the
/// configured address and sends READY; the OPEN read belongs to the worker.
fn target_setup(target: SocketAddr) -> SetupFactory<TcpStream> {
    Arc::new(move |mut stream: pump::Stream| {
        Box::pin(async move {
            let tcp = protocol::connect_admitted(&mut stream, target).await?;
            Ok((stream, tcp))
        })
    })
}

/// Fixed-target run body shared by both serving shapes: the copy loop.
fn pump_run() -> RunFactory<TcpStream> {
    Arc::new(|stream: pump::Stream, tcp: TcpStream| {
        Box::pin(async move { pump::pump(stream, tcp).await })
    })
}

/// Builds one worker task: read the request, charge and take a slot when
/// gated, run the shape-specific setup, then the long-lived body — all under
/// one total setup deadline. `extra` marks the single bounded setup-only
/// worker spawned while all service slots are busy: it frees the extra flag
/// as soon as it owns a service slot (or on any other end), so the next
/// excess OPEN is answered too. A gated worker holds its service slot until
/// its body ends, whether or not the stream handle outlives the body.
fn spawn_worker<S: Send + 'static>(
    pair: (SendStream, RecvStream),
    gate: Option<Arc<StreamGate>>,
    extra: bool,
    extra_place: Arc<ExtraPlace>,
    setup: SetupFactory<S>,
    run: RunFactory<S>,
) -> Pin<Box<dyn Future<Output = WorkerResult> + Send>> {
    Box::pin(async move {
        let mut extra_flag = ExtraFlag(extra.then(|| Arc::clone(&extra_place)));
        let mut stream = pump::Stream::new(pair);
        let (stream, artifact, _slot) = tokio::time::timeout(protocol::SETUP_TIMEOUT, async {
            // The one-byte OPEN is read exactly once, before any budget
            // admission, so a malformed request keeps answering 2 at any quota.
            protocol::read_request(&mut stream).await?;
            let slot = match &gate {
                None => None,
                Some(gate) => {
                    let slot = admit_to_service(gate, &mut stream).await?;
                    extra_flag.clear();
                    Some(slot)
                }
            };
            let (stream, artifact) = setup(stream).await?;
            Ok::<_, ForwardError>((stream, artifact, slot))
        })
        .await
        .map_err(|_| ForwardError::Deadline)??;
        run(stream, artifact).await
    })
}

impl Session {
    /// Forwards an owned local TCP stream after the fixed-target status succeeds.
    /// At most 16 calls are admitted; no SDK task or waiting admission queue is created.
    /// cancel-safe: NO — cancellation drops TCP and resets this QUIC stream only.
    pub async fn forward(&self, tcp: TcpStream) -> Result<ForwardStats, ForwardError> {
        self.forward_input(LocalForward::Tcp(tcp)).await
    }

    /// Shared worker body for both forwarding inputs. The stream permit is
    /// taken here; setup, reply and pumping keep it, the worker and the
    /// cloned link until copying ends. cancel-safe: NO — like `forward`.
    pub(crate) async fn forward_input(
        &self,
        input: LocalForward,
    ) -> Result<ForwardStats, ForwardError> {
        match input {
            LocalForward::Tcp(tcp) => {
                let _permit = self
                    .streams
                    .try_acquire()
                    .map_err(|_| ForwardError::Capacity)?;
                let result = async {
                    let stream = protocol::open(&self.connection).await?;
                    pump::pump(stream, tcp).await
                }
                .await;
                self.classified(result)
            }
            LocalForward::Tracked { kind, mut reply } => {
                // A failed permit is classified for the caller, never `Closed`.
                let _permit = match self.streams.try_acquire() {
                    Ok(permit) => permit,
                    Err(_) => return self.failed_tracked(reply, ForwardError::Capacity),
                };
                // Caller disappearance during setup is selected against
                // `open`; the vanished caller's guarded stream is dropped.
                let opened = tokio::select! {
                    biased;
                    opened = protocol::open(&self.connection) => opened,
                    () = std::future::poll_fn(|cx| reply.poll_closed(cx)) => {
                        // An abandoned request is not a path failure.
                        return Ok(ForwardStats { to_peer: 0, from_peer: 0 });
                    }
                };
                let stream = match opened {
                    Ok(stream) => stream,
                    // Every classified setup failure (including the
                    // close-reason mapping) reaches the caller unchanged.
                    Err(error) => {
                        let error = self.classified(Err(error)).unwrap_err();
                        return self.failed_tracked(reply, error);
                    }
                };
                let (app, worker_half) = tokio::io::duplex(8192);
                if reply
                    .send(Ok((ServiceStream::from_duplex(app), kind)))
                    .is_err()
                {
                    // Losing this race drops both duplex halves and the
                    // guarded QUIC stream; nothing is pumped or retried, and
                    // the abandoned request is not a path failure.
                    return Ok(ForwardStats {
                        to_peer: 0,
                        from_peer: 0,
                    });
                }
                let (read, write) = tokio::io::split(worker_half);
                self.classified(pump::copy_halves(stream, read, write).await)
            }
        }
    }

    /// The single close-reason classification of one worker result; the TCP
    /// path and the tracked path share it unchanged.
    fn classified(
        &self,
        result: Result<ForwardStats, ForwardError>,
    ) -> Result<ForwardStats, ForwardError> {
        result.map_err(|error| {
            // A decoded budget refusal is a typed outcome: it is never
            // replaced by a subsequently observed connection close reason.
            if matches!(error, ForwardError::LimitReached) {
                return error;
            }
            match self.connection.close_reason() {
                // Denied and clean-close classification flows through the shared
                // mapping; without a close reason the original error stays.
                Some(reason) => {
                    observe::emit(observe::forward_lost_line(observe::close_cause(&reason)));
                    ForwardError::from_connection_error(reason)
                }
                None => {
                    if matches!(error, ForwardError::PathUnavailable) {
                        observe::emit(observe::forward_lost_line("open-failed"));
                    }
                    error
                }
            }
        })
    }

    /// Delivers one classified failure to the tracked caller through the
    /// oneshot and returns the same error as the worker result.
    fn failed_tracked(
        &self,
        reply: oneshot::Sender<Result<(ServiceStream, PathKind), ForwardError>>,
        error: ForwardError,
    ) -> Result<ForwardStats, ForwardError> {
        let _ = reply.send(Err(error));
        Err(error)
    }

    /// Serves only this validated fixed loopback target, never a peer-supplied address.
    /// Owns at most 16 workers and joins every worker before returning. Individual
    /// stream failures are counted without aborting other streams. `stop` closes
    /// the QUIC session, aborts outstanding workers and joins their terminal results.
    /// cancel-safe: NO — dropping the serve future closes the session and aborts its
    /// workers, but cannot await their termination. Use `stop` for joined shutdown.
    pub async fn serve(
        &mut self,
        target: SocketAddr,
        stop: impl Future<Output = ()>,
    ) -> Result<ServeReport, ForwardError> {
        if !target.ip().to_canonical().is_loopback() || target.port() == 0 {
            return Err(ForwardError::InvalidTarget);
        }
        self.serve_loop(stop, None, target_setup(target), pump_run())
            .await
    }

    /// Fixed-target serving under a stream gate: the authenticated Server key
    /// is charged per admitted stream and the charge lives as long as the
    /// stream itself.
    pub(crate) async fn serve_gated(
        &mut self,
        gate: StreamGate,
        target: SocketAddr,
        stop: impl Future<Output = ()>,
    ) -> Result<ServeReport, ForwardError> {
        if !target.ip().to_canonical().is_loopback() || target.port() == 0 {
            return Err(ForwardError::InvalidTarget);
        }
        self.serve_loop(stop, Some(&gate), target_setup(target), pump_run())
            .await
    }

    /// Accept loop shared by the fixed-target and the in-process serving: at most
    /// `STREAM_LIMIT` workers (plus at most one bounded setup-only worker while
    /// all service slots are busy under a gate; that extra worker never becomes
    /// a seventeenth concurrent service worker), joined before returning, `stop`
    /// closes the session. cancel-safe: NO — see [`Session::serve`].
    async fn serve_loop<S: Send + 'static>(
        &mut self,
        stop: impl Future<Output = ()>,
        gate: Option<&StreamGate>,
        setup: SetupFactory<S>,
        run: RunFactory<S>,
    ) -> Result<ServeReport, ForwardError> {
        let context = SinkContext::capture();
        let close = CloseOnExit(&self.connection);
        let mut tasks = JoinSet::new();
        let mut report = ServeReport::default();
        tokio::pin!(stop);
        let gate = gate.cloned().map(Arc::new);
        // At most one extra setup-only worker while all service slots are busy.
        let extra_place = Arc::new(ExtraPlace::default());
        let mut stopped = false;
        let mut outcome = loop {
            tokio::select! {
                biased;
                _ = &mut stop => {
                    stopped = true;
                    break Ok(());
                }
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(result) = result
                        && let Err(error) = report.record(result) {
                        break Err(error);
                    }
                }
                () = extra_place.freed.notified() => {}
                pair = self.connection.accept_bi(),
                    if tasks.len() < usize::from(STREAM_LIMIT)
                        || (gate.is_some()
                            && tasks.len() == usize::from(STREAM_LIMIT)
                            && !extra_place.busy.load(Ordering::Relaxed)) => {
                    match pair {
                        Ok(pair) => {
                            let extra =
                                gate.is_some() && tasks.len() == usize::from(STREAM_LIMIT);
                            if extra {
                                extra_place.busy.store(true, Ordering::Relaxed);
                            }
                            tasks.spawn(context.clone().wrap_gated(spawn_worker(
                                pair,
                                gate.clone(),
                                extra,
                                Arc::clone(&extra_place),
                                Arc::clone(&setup),
                                Arc::clone(&run),
                            ), WorkLane::Worker));
                        }
                        Err(reason) => {
                            observe::emit(observe::serve_ended_line(
                                observe::close_cause(&reason),
                                self.hit_silence(),
                            ));
                            match ForwardError::from_connection_error(reason) {
                                // The peer's application close is a clean session
                                // end; only a non-application failure is a lost path.
                                ForwardError::PeerClosed => break Ok(()),
                                ForwardError::AccessDenied => break Err(ForwardError::AccessDenied),
                                _ => break Err(ForwardError::PathUnavailable),
                            }
                        }
                    }
                }
            }
        };
        // A worker already finished before `stop` keeps its own verdict.
        while stopped && let Some(result) = tasks.try_join_next() {
            if let Err(error) = report.record(result) {
                outcome = Err(error);
            }
        }
        drop(close);
        tasks.abort_all();
        while let Some(result) = tasks.join_next().await {
            let recorded = if stopped {
                report.record_stopped(result)
            } else {
                report.record(result)
            };
            if let Err(error) = recorded {
                outcome = Err(error);
            }
        }
        outcome.map(|()| report)
    }
}
