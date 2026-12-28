//! The handover step (leaf BDAY-2c-1): a birthday-trial hit becomes a QUIC session. It takes the
//! socket that a hit gave a NAT mapping and the endpoint of the hit peer, binds a hit endpoint,
//! attaches the socket to it (the trial's own datagrams are kept out of QUIC) and either dials the
//! peer's key (the hard side) or waits for the peer's handshake (the easy side). The session that
//! comes out owns its endpoint, so the endpoint and the socket live exactly as long as the session.

use std::{
    net::SocketAddrV4,
    sync::Arc,
    time::{Duration, Instant},
};

use iroh_base::PublicKey;
use shaar_p2p::HitCounts;
use tokio::net::UdpSocket;

use super::{HitEndpoint, HitResume};
use crate::identity::Identity;
use crate::identity::PeerKey;
use crate::network::signaling::spray;
use crate::network::{
    Accepted, AdmissionSlots, Allowlist, ControlConnection, ControlContext, Limits, NetworkError,
    Session,
};

/// Which end of the handshake this device is after a hit.
pub(crate) enum Direction {
    /// The hard side dials the key of the peer over the hit socket.
    Dial(PublicKey),
    /// The easy side waits for the handshake of an allowed peer on its spray socket.
    Accept,
    /// The easy side waits for the handshake of one bound peer: TLS `remote_id` must equal the
    /// key, even when another allowed key would also pass the allowlist.
    AcceptExpected(PublicKey),
}

impl Direction {
    /// The accept binding a hit resume must use (leaf RESUME-1): exactly the session's own
    /// authenticated peer, never another allowlisted one. The production resume path and its
    /// test both go through this constructor, so the test exercises the selection production
    /// makes.
    pub(crate) fn resume_of(peer: PeerKey) -> Self {
        Self::AcceptExpected(peer.to_iroh())
    }
}

/// What a role gives the handover once: its identity, whom it lets in, its limits and the
/// admission pool it shares with its main endpoints.
pub(crate) struct Handover {
    identity: Identity,
    allowed: Allowed,
    limits: Limits,
    slots: AdmissionSlots,
    settings: crate::ConnectionSettings,
    control: Option<ControlContext>,
}

/// The handover's allowed-key storage. `Shared` is the role's own live
/// allowlist: the handover holds a handle to the same table, so every
/// hit endpoint it binds authenticates against the very same storage as the
/// role's native endpoint and its Server ingress — never a per-open copy.
enum Allowed {
    /// Raw keys as given; the storage is built per open (the Client handover
    /// and the fixtures use this constructor).
    Raw(Box<[PublicKey]>),
    /// The shared role storage, cloned per open at zero rebuild cost.
    Shared(Allowlist),
}

impl Handover {
    pub(crate) fn new(
        identity: &Identity,
        allowed: &[PublicKey],
        limits: Limits,
        slots: AdmissionSlots,
    ) -> Self {
        Self {
            identity: identity.clone(),
            allowed: Allowed::Raw(allowed.into()),
            limits,
            slots,
            settings: crate::ConnectionSettings::default(),
            control: None,
        }
    }

    /// [`Self::new`] over the role's OWN live allowlist: the handover
    /// holds a handle to the same table, so the hit endpoint it binds
    /// authenticates against the same storage as the native endpoint and the
    /// ingress — the storage is never rebuilt per open.
    pub(crate) fn with_allowlist(
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        slots: AdmissionSlots,
    ) -> Self {
        Self {
            identity: identity.clone(),
            allowed: Allowed::Shared(allowlist),
            limits,
            slots,
            settings: crate::ConnectionSettings::default(),
            control: None,
        }
    }

    /// Uses the role's connection timing for the hit socket transport.
    pub(crate) fn with_settings(mut self, settings: crate::ConnectionSettings) -> Self {
        self.settings = settings;
        self
    }

    /// [`Self::with_allowlist`] plus the control-pool context, so the hit
    /// endpoints it binds admit control handshakes too.
    pub(crate) fn with_control(mut self, control: ControlContext) -> Self {
        self.control = Some(control);
        self
    }

    /// The allowed-key table of the next hit endpoint: a clone of
    /// the shared handle, or a build from the raw keys of [`Self::new`].
    fn open_allowlist(&self) -> Result<Allowlist, NetworkError> {
        match &self.allowed {
            Allowed::Shared(allowlist) => Ok(allowlist.clone()),
            Allowed::Raw(keys) => {
                let allowed: Vec<PeerKey> =
                    keys.iter().map(|key| PeerKey::from_iroh(*key)).collect();
                Allowlist::new(&allowed)
            }
        }
    }

    /// Turns a hit into a session within `window`: the endpoint is closed and the socket released
    /// when the handshake does not complete in time or fails. One attempt, no retry: the hit peer
    /// is the only source the endpoint hears.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    #[cfg(test)]
    pub(crate) async fn open(
        &self,
        socket: UdpSocket,
        peer: SocketAddrV4,
        direction: Direction,
        window: Duration,
    ) -> Result<Session, NetworkError> {
        self.open_counted(socket, peer, direction, window).await.0
    }

    /// [`Self::open`] together with the datagrams that passed through the hit socket until the
    /// handshake ended or was given up (all zero when no endpoint could be made).
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    #[cfg(test)]
    pub(crate) async fn open_counted(
        &self,
        socket: UdpSocket,
        peer: SocketAddrV4,
        direction: Direction,
        window: Duration,
    ) -> (Result<Session, NetworkError>, HitCounts) {
        let (opened, counts) = self
            .open_counted_accepted(socket, peer, direction, window)
            .await;
        (
            opened.and_then(|accepted| accepted.into_data_or_refuse()),
            counts,
        )
    }

    /// Turns a hit into the accepted connection within `window`: a data session or a control
    /// connection by ALPN, with the datagrams that passed through the hit socket until the
    /// handshake ended or was given up (all zero when no endpoint could be made).
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    pub(crate) async fn open_counted_accepted(
        &self,
        socket: UdpSocket,
        peer: SocketAddrV4,
        direction: Direction,
        window: Duration,
    ) -> (Result<Accepted, NetworkError>, HitCounts) {
        self.open_accepted_until(
            Arc::new(socket),
            peer,
            direction,
            window,
            std::future::pending(),
        )
        .await
    }

    /// [`Self::open_counted`] over a shared socket (leaf RESUME-1): the socket
    /// of a lost hit session, whose NAT mapping may still be alive, for a dial
    /// or an accept of the same peer.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    #[cfg(test)]
    pub(crate) async fn open_shared(
        &self,
        socket: Arc<UdpSocket>,
        peer: SocketAddrV4,
        direction: Direction,
        window: Duration,
    ) -> (Result<Session, NetworkError>, HitCounts) {
        self.open_shared_until(socket, peer, direction, window, std::future::pending())
            .await
    }

    /// [`Self::open_counted_accepted`] for a data session over a shared socket (leaf RESUME-1):
    /// the socket of a lost hit session, whose NAT mapping may still be alive. It ends with
    /// `Closed` when `stop` completes first; the endpoint is closed and the socket released on
    /// that path too.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    pub(crate) async fn open_shared_until(
        &self,
        socket: Arc<UdpSocket>,
        peer: SocketAddrV4,
        direction: Direction,
        window: Duration,
        stop: impl std::future::Future<Output = ()>,
    ) -> (Result<Session, NetworkError>, HitCounts) {
        let (opened, counts) = self
            .open_accepted_until(socket, peer, direction, window, stop)
            .await;
        // Control connections cannot come through this data-only legacy path;
        // one that does is refused with code 2.
        (
            opened.and_then(|accepted| accepted.into_data_or_refuse()),
            counts,
        )
    }

    async fn open_accepted_until(
        &self,
        socket: Arc<UdpSocket>,
        peer: SocketAddrV4,
        direction: Direction,
        window: Duration,
        stop: impl std::future::Future<Output = ()>,
    ) -> (Result<Accepted, NetworkError>, HitCounts) {
        let allowlist = match self.open_allowlist() {
            Ok(allowlist) => allowlist,
            Err(error) => return (Err(error), HitCounts::default()),
        };
        let mut endpoint = match HitEndpoint::bind_with_settings(
            &self.identity,
            allowlist,
            self.limits,
            self.slots.clone(),
            self.settings,
        )
        .await
        {
            Ok(endpoint) => endpoint,
            Err(error) => return (Err(error), HitCounts::default()),
        };
        if let Some(control) = &self.control {
            endpoint.attach_control(control.clone());
        }
        if let Err(error) = endpoint.attach_shared(socket, peer, spray::is_datagram) {
            endpoint.close().await;
            return (Err(error), HitCounts::default());
        }
        let wait = async {
            match direction {
                Direction::Dial(key) => {
                    tokio::time::timeout(window, endpoint.connect(PeerKey::from_iroh(key)))
                        .await
                        .map(|r| r.map(Accepted::Data))
                }
                Direction::Accept => {
                    endpoint.follow_first_source();
                    tokio::time::timeout(window, endpoint.accept_any()).await
                }
                Direction::AcceptExpected(key) => {
                    endpoint.follow_first_source();
                    let key = PeerKey::from_iroh(key);
                    tokio::time::timeout(window, endpoint.accept_any_expected(key)).await
                }
            }
            .unwrap_or(Err(NetworkError::Deadline))
        };
        let opened = tokio::select! {
            opened = wait => opened,
            () = stop => Err(NetworkError::Closed),
        };
        let counts = endpoint.counts();
        match opened {
            Ok(accepted) => match accepted {
                Accepted::Data(mut session) => {
                    session.owner = Some(endpoint);
                    (Ok(Accepted::Data(session)), counts)
                }
                Accepted::Control(mut control) => {
                    control.attach_owner(endpoint);
                    (Ok(Accepted::Control(control)), counts)
                }
            },
            Err(error) => {
                // Reported at once: the socket is detached first, and the drain of the endpoint
                // (which waits for a peer that never answered) runs in the background, so a failed
                // dial ends inside its window and not after it (leaf RESUME-2, CI run 46618568363).
                // A dialer learns of a denial only from the close frame, so that one leaves first.
                if error == NetworkError::AccessDenied {
                    endpoint.close_after_flush();
                } else {
                    endpoint.close_in_background();
                }
                (Err(error), counts)
            }
        }
    }
}

/// Longest wait for the handshake of a handover, on either side, counted from the hit.
pub(crate) const HANDOVER_WINDOW: Duration = Duration::from_secs(15);
/// Longest wait to give a finished session to whoever collects it (the role loop or the dial); a
/// session that nobody collects in time is closed, not kept.
const DELIVERY_WINDOW: Duration = Duration::from_secs(5);

/// Where a hit tells the dialing side that its peer denied the key; clones share it.
#[derive(Clone)]
pub(crate) struct HitDenial(tokio::sync::watch::Sender<bool>);

impl Default for HitDenial {
    fn default() -> Self {
        Self(tokio::sync::watch::channel(false).0)
    }
}

impl HitDenial {
    fn report(&self) {
        self.0.send_replace(true);
    }

    /// Whether a denial was reported since the last take.
    pub(crate) fn take(&self) -> bool {
        self.0.send_if_modified(std::mem::take)
    }

    /// Resolves while a reported denial is not taken.
    /// cancel-safe: YES — it only watches.
    pub(crate) async fn reported(&self) {
        let _ = self.0.subscribe().wait_for(|denied| *denied).await;
    }

    /// The session if it is still open; one that the peer ended with its denial is reported.
    pub(crate) fn usable(&self, session: Session) -> Option<Session> {
        if session.is_open() {
            return Some(session);
        }
        if session.is_denied() {
            self.report();
        }
        None
    }
}

/// The handover of a role together with the one-slot channel on which the sessions of its hits
/// reach the role (the accept loop of the Server, the next dial of the Client).
#[derive(Clone)]
pub(crate) struct HitSink {
    handover: Arc<Handover>,
    sessions: tokio::sync::mpsc::Sender<Session>,
    controls: Option<tokio::sync::mpsc::Sender<ControlConnection>>,
    denial: Option<HitDenial>,
}

impl HitSink {
    /// A sink whose sessions go to a mailbox that outlives it.
    pub(crate) fn over(handover: Handover, sessions: tokio::sync::mpsc::Sender<Session>) -> Self {
        Self {
            handover: Arc::new(handover),
            sessions,
            controls: None,
            denial: None,
        }
    }

    /// Also tells `denial` when the peer denies a hit that this side dials.
    pub(crate) fn reporting(mut self, denial: HitDenial) -> Self {
        self.denial = Some(denial);
        self
    }

    /// The sink and the receiver that the role reads the sessions of its hits from.
    pub(crate) fn channel(handover: Handover) -> (Self, tokio::sync::mpsc::Receiver<Session>) {
        let (sessions, receiver) = tokio::sync::mpsc::channel(1);
        (
            Self {
                handover: Arc::new(handover),
                sessions,
                controls: None,
                denial: None,
            },
            receiver,
        )
    }

    /// [`Self::channel`] plus the receiver of the control connections the handover accepts.
    pub(crate) fn channel_with_control(
        handover: Handover,
    ) -> (
        Self,
        tokio::sync::mpsc::Receiver<Session>,
        tokio::sync::mpsc::Receiver<ControlConnection>,
    ) {
        let (sessions, session_receiver) = tokio::sync::mpsc::channel(1);
        let (controls, control_receiver) = tokio::sync::mpsc::channel(1);
        (
            Self {
                handover: Arc::new(handover),
                sessions,
                controls: Some(controls),
                denial: None,
            },
            session_receiver,
            control_receiver,
        )
    }

    /// Turns one hit into a session or a control connection, gives it to the receiver and prints
    /// one operator line. `true` when it was delivered.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    pub(crate) async fn deliver(
        &self,
        socket: UdpSocket,
        peer: SocketAddrV4,
        direction: Direction,
    ) -> bool {
        let started = tokio::time::Instant::now();
        let dir = direction_word(&direction);
        let dials = matches!(direction, Direction::Dial(_));
        let (opened, counts) = self
            .handover
            .open_counted_accepted(socket, peer, direction, HANDOVER_WINDOW)
            .await;
        let outcome = match opened {
            Ok(Accepted::Data(mut session)) => {
                session.resume = Some(Arc::clone(&self.handover));
                match self.sessions.send_timeout(session, DELIVERY_WINDOW).await {
                    Ok(()) => Ok(()),
                    Err(_) => Err("undelivered"),
                }
            }
            Ok(Accepted::Control(control)) => match &self.controls {
                Some(sender) => match sender.send_timeout(control, DELIVERY_WINDOW).await {
                    Ok(()) => Ok(()),
                    Err(_) => Err("undelivered"),
                },
                // Client sinks never accept control.
                None => Err("undelivered"),
            },
            Err(error) => {
                // An accepting side that fails this way has refused its dialer itself.
                if dials
                    && error == NetworkError::AccessDenied
                    && let Some(denial) = &self.denial
                {
                    denial.report();
                }
                Err(failure_token(&error))
            }
        };
        crate::network::observe::emit(outcome_line(outcome, started.elapsed(), counts, dir));
        outcome.is_ok()
    }
}

/// How long a lost hit session may be resumed over its own socket (leaf RESUME-1).
pub(crate) const RESUME_WINDOW: Duration = Duration::from_secs(20);
/// Longest wait of one dial over the kept socket.
pub(crate) const RESUME_DIAL: Duration = Duration::from_secs(3);
/// Most resumes of one hit.
pub(crate) const MAX_RESUMES: u8 = 3;

/// Whether a hit session that ended may be resumed: the path lost it (the peer did not close it
/// and nobody stopped it) and fewer than [`MAX_RESUMES`] resumes were made.
pub(crate) fn may_resume(lost: bool, resumes: u8) -> bool {
    lost && resumes < MAX_RESUMES
}

/// Whether the end of a link, by its token, is a loss of the path. A close by the peer or by this
/// side is not: the accepting side does not resume such a session, so a dial would only wait.
pub(crate) fn resumable_loss(token: &str) -> bool {
    !matches!(token, "peer-closed" | "local")
}

/// What the dialing side keeps of a lost link for a resume, and the token of the line that says
/// why it keeps nothing (leaf RESUME-2): `kept` was read from the session while it still held its
/// endpoint, `token` names how the link ended, `hit` says whether it was a hit session. A link
/// that is not a hit session has nothing to resume and says nothing.
pub(crate) fn keep_resume<T>(
    kept: Option<T>,
    token: &str,
    hit: bool,
) -> (Option<T>, Option<&'static str>) {
    match kept {
        Some(kept) if resumable_loss(token) => (Some(kept), None),
        Some(_) => (None, Some("not-resumable")),
        None if hit => (None, Some("not-kept")),
        None => (None, None),
    }
}

/// Room that a dial over the kept socket leaves before the deadline of its attempt (leaf
/// RESUME-2): its window starts only after the endpoint is bound, so a window equal to the time
/// left would end after the deadline and the owner would cancel the dial before any outcome. The
/// bind is not bounded by it: when it takes longer, the owner cancels the dial and the report says
/// `cancelled`.
pub(crate) const RESUME_MARGIN: Duration = Duration::from_millis(500);

/// The window of one dial over the kept socket when `remaining` of the attempt is left: at most
/// [`RESUME_DIAL`], short of the deadline by [`RESUME_MARGIN`] or by half of the time left when
/// that is less (a short attempt keeps a window); `None` when no time is left.
pub(crate) fn resume_window(remaining: Duration) -> Option<Duration> {
    let window = remaining - RESUME_MARGIN.min(remaining / 2);
    (!window.is_zero()).then_some(window.min(RESUME_DIAL))
}

/// The report of one resume attempt, made exactly once: by [`Self::finish`] with the outcome or,
/// when the attempt is dropped before it ends (the owner's deadline, a cancel), by the drop with
/// the token `cancelled` (leaf RESUME-2).
pub(crate) struct ResumeReport<F: FnOnce(Result<(), &str>, u64)> {
    began: Instant,
    sink: Option<F>,
}

impl<F: FnOnce(Result<(), &str>, u64)> ResumeReport<F> {
    /// Starts the clock of an attempt that `sink` reports with the outcome and the milliseconds.
    pub(crate) fn begin(sink: F) -> Self {
        Self {
            began: Instant::now(),
            sink: Some(sink),
        }
    }

    /// Reports the end of the attempt.
    pub(crate) fn finish(mut self, outcome: Result<(), &str>) {
        self.report(outcome);
    }

    fn report(&mut self, outcome: Result<(), &str>) {
        if let Some(sink) = self.sink.take() {
            sink(
                outcome,
                u64::try_from(self.began.elapsed().as_millis()).unwrap_or(u64::MAX),
            );
        }
    }
}

impl<F: FnOnce(Result<(), &str>, u64)> Drop for ResumeReport<F> {
    fn drop(&mut self) {
        self.report(Err("cancelled"));
    }
}

impl HitResume {
    /// Dials the peer again, or accepts it again, over the socket that the lost session kept: the
    /// NAT mapping may still be alive. No trial and no search; the token names why it failed.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    pub(crate) async fn open(
        self,
        direction: Direction,
        window: Duration,
    ) -> Result<Session, &'static str> {
        self.open_until(direction, window, std::future::pending())
            .await
    }

    /// [`Self::open`] that ends with the token `closed` when `stop` completes first, with the
    /// endpoint closed and the socket released.
    /// cancel-safe: NO — cancellation drops a bound endpoint without a drain.
    pub(crate) async fn open_until(
        self,
        direction: Direction,
        window: Duration,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<Session, &'static str> {
        let Self {
            socket,
            peer,
            handover,
        } = self;
        let (opened, _) = handover
            .open_shared_until(socket, peer, direction, window, stop)
            .await;
        match opened {
            Ok(mut session) => {
                session.resume = Some(handover);
                Ok(session)
            }
            Err(error) => Err(failure_token(&error)),
        }
    }
}

/// The word of the direction of a handover's QUIC handshake for the operator line: the side that
/// dials or the side that accepts (leaf BDAY-1b-4b-0).
fn direction_word(direction: &Direction) -> &'static str {
    match direction {
        Direction::Dial(_) => "dial",
        Direction::Accept | Direction::AcceptExpected(_) => "accept",
    }
}

/// The word that names why a handover failed: a fixed token, never an address or a key.
pub(super) fn failure_token(error: &NetworkError) -> &'static str {
    match error {
        NetworkError::Deadline => "deadline",
        NetworkError::AccessDenied => "access-denied",
        NetworkError::PeerMismatch => "peer-mismatch",
        NetworkError::Capacity => "capacity",
        NetworkError::Closed => "closed",
        NetworkError::Connect { .. } | NetworkError::Handshake { .. } | NetworkError::Protocol => {
            "handshake"
        }
        _ => "other",
    }
}

/// The operator line of one handover: the outcome, the time and the counts of the datagrams that
/// passed through the hit socket (QUIC sent, QUIC received, kept from QUIC, of those from another
/// source than the hit peer, how many such sources, and whether the transport followed the source
/// of the first QUIC datagram), nothing else.
pub(super) fn outcome_line(
    outcome: Result<(), &'static str>,
    elapsed: Duration,
    counts: HitCounts,
    direction: &'static str,
) -> String {
    let outcome = match outcome {
        Ok(()) => "ok".to_owned(),
        Err(token) => format!("failed:{token}"),
    };
    format!(
        "shaar: spray handover outcome={outcome} elapsed_ms={} quic_tx={} quic_rx={} quic_dropped={} quic_foreign={} foreign_sources={} quic_follow={} dir={direction}",
        elapsed.as_millis(),
        counts.sent,
        counts.received,
        counts.dropped,
        counts.foreign,
        counts.foreign_sources,
        u8::from(counts.followed)
    )
}
