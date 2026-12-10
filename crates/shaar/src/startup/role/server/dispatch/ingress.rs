//! The private Server ingress: Session provenance (local Server key and exact
//! admission pool), peer authentication against the immutable allowed-key
//! storage, and the live-session pool bound, before an admitted session
//! exists.

use std::sync::Arc;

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
    /// The authenticated peer key is not in the immutable allowed-key storage.
    NotAllowlisted,
    /// The live-session pool has no free slot.
    PoolFull,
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
            Self::PoolFull => "shaar: ingress rejected a session on a full session pool",
        }
    }
}

/// The ingress provenance of one Server: its local key, the token of the one
/// admission pool it serves through, a clone of the immutable allowed-key
/// backing (the same allocation the endpoints authenticate against), and the
/// live-session pool bound.
#[derive(Clone)]
pub(in crate::startup) struct Ingress {
    local: PeerKey,
    pool: usize,
    allowed: Arc<[PeerKey]>,
    capacity: usize,
}

impl Ingress {
    /// Copies the provenance from the identity, the exact bound pool the
    /// sessions are served through, and the allowlist the endpoints
    /// authenticate against: the ingress holds a clone of the SAME backing
    /// allocation, so both sides always read one immutable storage.
    pub(in crate::startup) fn new(
        identity: &Identity,
        slots: &std::sync::Arc<tokio::sync::Semaphore>,
        allowlist: &Allowlist,
        capacity: usize,
    ) -> Self {
        Self {
            local: PeerKey::of(identity),
            pool: Origin::pool_token(slots),
            allowed: allowlist.backing().clone(),
            capacity,
        }
    }

    /// The decision for one accepted session: it must carry the provenance of
    /// this Server's own key and this Server's one admission pool, its peer
    /// must be an allowed key other than this Server's own key, and the pool
    /// must have a free slot while `live_sessions` sessions are served.
    pub(in crate::startup) fn decision(
        &self,
        origin: Option<Origin>,
        peer: PeerKey,
        live_sessions: usize,
    ) -> Result<(), Rejection> {
        self.decision_resumed(origin, peer)?;
        if live_sessions >= self.capacity {
            return Err(Rejection::PoolFull);
        }
        Ok(())
    }

    /// The decision for a RESUMED session of one parked hit arm: the same
    /// provenance, local-key and allowed-key checks, while the pool bound is
    /// carried by the permit the hit endpoint already took at the resume open
    /// (a parked arm holds no live count, so the `JoinSet`-derived
    /// `live_sessions` argument does not exist at this point; the permit is
    /// this task's only count and it is counted once, unparked, by the loop).
    pub(in crate::startup) fn decision_resumed(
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
        if self.allowed.binary_search(&peer).is_err() {
            return Err(Rejection::NotAllowlisted);
        }
        Ok(())
    }

    /// Makes the [`AdmittedSession`] only after the check passes; a refused
    /// session comes back owned, and dropping it is the terminal reject: the
    /// connection closes, no service and no admitted event is reached.
    #[expect(
        clippy::result_large_err,
        reason = "a refused session comes back owned for its terminal reject"
    )]
    pub(in crate::startup) fn admit(
        &self,
        session: Session,
        live_sessions: usize,
    ) -> Result<AdmittedSession, (Session, Rejection)> {
        match self.decision(session.accepted_by(), session.peer_id(), live_sessions) {
            Ok(()) => Ok(AdmittedSession { session }),
            Err(rejection) => Err((session, rejection)),
        }
    }

    /// [`Self::admit`] for a resumed hit session of a parked arm: the same
    /// checks without the loop's live-count argument (see
    /// [`Self::decision_resumed`]).
    #[expect(
        clippy::result_large_err,
        reason = "a refused session comes back owned for its terminal reject"
    )]
    pub(in crate::startup) fn admit_resumed(
        &self,
        session: Session,
    ) -> Result<AdmittedSession, (Session, Rejection)> {
        match self.decision_resumed(session.accepted_by(), session.peer_id()) {
            Ok(()) => Ok(AdmittedSession { session }),
            Err(rejection) => Err((session, rejection)),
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
