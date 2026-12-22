//! The private Server ingress: Session provenance (local Server key and exact
//! admission pool), peer authentication against the live allowed-key table
//! (one shared handle), and the live-session pool bound, before an admitted session
//! exists.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, Origin, Session};

/// Why one accepted Session was refused at the ingress of this Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::startup) enum Rejection {
    /// The session carries no recorded local provenance.
    NoProvenance,
    /// The session was accepted by another Server's endpoint, not this one.
    ForeignServer,
    /// The session was accepted over a different admission pool than the one
    /// this Server serves through.
    ForeignPool,
    /// The authenticated peer key is this Server's own key: a foreign Server,
    /// never an allowlisted client of this Server.
    LocalKey,
    /// The authenticated peer key is not Active in the live allowed-key table.
    NotAllowlisted,
    /// The Server's admission gate is closed to new sessions.
    Paused,
}

impl Rejection {
    /// The operator line of one ingress rejection; it names no key material.
    pub(in crate::startup) fn line(self) -> &'static str {
        match self {
            Self::NoProvenance => "shaar: ingress rejected a session without local provenance",
            Self::ForeignServer => "shaar: ingress rejected a session of another local Server",
            Self::ForeignPool => "shaar: ingress rejected a session of another admission pool",
            Self::LocalKey => "shaar: ingress rejected a session of this Server's own key",
            Self::NotAllowlisted => "shaar: ingress rejected a session outside the allowlist",
            Self::Paused => "shaar: ingress refused a new session while admission is closed",
        }
    }
}

/// Crate-private admission gate of one Server: open by default. Closing it
/// refuses NEW sessions at the ingress with the same application close code an
/// unknown key gets, while every already admitted session keeps running.
#[derive(Clone)]
pub(in crate::startup) struct AdmissionGate {
    open: Arc<AtomicBool>,
}

impl AdmissionGate {
    /// A gate that admits new sessions.
    pub(in crate::startup) fn new() -> Self {
        Self {
            open: Arc::new(AtomicBool::new(true)),
        }
    }

    /// A gate closed at birth: refuses new sessions until it is opened.
    pub(in crate::startup) fn closed() -> Self {
        Self {
            open: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Closes admission of new sessions; idempotent.
    pub(in crate::startup) fn close(&self) {
        self.open.store(false, Ordering::Release);
    }

    /// Reopens admission of new sessions; idempotent.
    pub(in crate::startup) fn open(&self) {
        self.open.store(true, Ordering::Release);
    }

    /// Whether new sessions are currently admitted.
    pub(in crate::startup) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }
}

impl Default for AdmissionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AdmissionGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmissionGate(..)")
    }
}

/// The ingress provenance of one Server: its local key, the token of the one
/// admission pool it serves through, and the ONE live allowed-key table the
/// endpoints authenticate against (every clone shares the same handle). The
/// live-session bound is the permit each session owns from that pool.
#[derive(Clone)]
pub(in crate::startup) struct Ingress {
    local: PeerKey,
    pool: usize,
    allowed: Allowlist,
    gate: AdmissionGate,
}

impl Ingress {
    /// Copies the provenance from the identity, the exact bound pool the
    /// sessions are served through, and the allowlist the endpoints
    /// authenticate against: the ingress holds a clone of the SAME live
    /// table handle, so both sides always read one shared storage.
    pub(in crate::startup) fn new(
        identity: &Identity,
        slots: &crate::network::AdmissionSlots,
        allowlist: &Allowlist,
    ) -> Self {
        Self {
            local: PeerKey::of(identity),
            pool: Origin::pool_token(slots),
            allowed: allowlist.clone(),
            gate: AdmissionGate::new(),
        }
    }

    /// Replaces this ingress's admission gate (the default is open).
    pub(in crate::startup) fn with_gate(mut self, gate: AdmissionGate) -> Self {
        self.gate = gate;
        self
    }

    /// The decision for one accepted or resumed session: it must carry the provenance of
    /// this Server's own key and this Server's one admission pool, and its peer must be an
    /// allowed key other than this Server's own key. The live-session bound is the permit
    /// the session owns from that pool, so no count is compared here. A closed
    /// admission gate refuses after the allowlist check. The registration in
    /// [`Self::admit`] re-checks the live table under the same write lock as
    /// every mutation.
    pub(in crate::startup) fn decision(
        &self,
        origin: Option<Origin>,
        peer: PeerKey,
    ) -> Result<(), Rejection> {
        let Some(origin) = origin else {
            return Err(Rejection::NoProvenance);
        };
        if origin.local != self.local {
            return Err(Rejection::ForeignServer);
        }
        if origin.pool != self.pool {
            return Err(Rejection::ForeignPool);
        }
        if peer == self.local {
            return Err(Rejection::LocalKey);
        }
        if !self.allowed.contains(&peer) {
            return Err(Rejection::NotAllowlisted);
        }
        if !self.gate.is_open() {
            return Err(Rejection::Paused);
        }
        Ok(())
    }

    /// Makes the [`AdmittedSession`] only after the check passes and the
    /// session is registered in the SAME live table under its write lock: a
    /// key removed or refused at that moment is refused here like an unknown
    /// key, and a removal after this registration drains and closes the
    /// session on `CloseLive`. A refused session comes back owned, and
    /// dropping it is the terminal reject: the connection closes, no service
    /// and no admitted event is reached.
    #[expect(
        clippy::result_large_err,
        reason = "a refused session comes back owned for its terminal reject"
    )]
    pub(in crate::startup) fn admit(
        &self,
        mut session: Session,
    ) -> Result<AdmittedSession, (Session, Rejection)> {
        let peer = session.peer_id();
        if let Err(rejection) = self.decision(session.accepted_by(), peer) {
            return Err((session, rejection));
        }
        let handle = session.close_handle();
        match self.allowed.register(peer, handle) {
            Ok(lease) => {
                session.attach_lease(lease);
                Ok(AdmittedSession { session })
            }
            // The key left the table between the check and the registration
            // (a removal or a refusal): the same rejection as an unknown key.
            Err(_) => Err((session, Rejection::NotAllowlisted)),
        }
    }
}

/// A Session that passed this Server's ingress. The wrapper has no other
/// constructor, so every serving path sees a validated session. `Debug` only
/// serves the typed `expect_err` of the controlled refusal fixtures.
#[derive(Debug)]
pub(in crate::startup) struct AdmittedSession {
    session: Session,
}

impl AdmittedSession {
    /// Hands the validated session to the serving implementation.
    pub(in crate::startup) fn into_inner(self) -> Session {
        self.session
    }
}
