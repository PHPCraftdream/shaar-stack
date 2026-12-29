//! The rotation desk of one Server: it issues the proof a contact asks for and
//! takes the contact's signed acceptance, running the application's durable
//! confirmation hook before the answer. The state is in the live table; no lock
//! is held across an await.

use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::FutureExt;

use crate::identity::{Identity, PeerKey};
use crate::network::{
    Acceptance, Allowlist, Answer, AnswerFuture, Confirmation, Flight, Gone, Request,
    RotationAnswers, RotationOffer, RotationPhase,
};
use crate::startup::facade::SdkError;

use super::super::{Domain, Signature};

/// The longest wait for the hook; below the client's 5 s answer bound, so that a
/// refusal still reaches it.
pub(in crate::startup::facade) const CONFIRM_BOUND: Duration = Duration::from_secs(3);
const DEFAULT_PROOF_VALIDITY: Duration = Duration::from_secs(5 * 60);
pub(super) const MAX_PROOF_VALIDITY: Duration = Duration::from_secs(60 * 60);
/// The first byte of an accepted-rotation message under [`Domain::Control`].
const ACCEPTANCE_KIND: u8 = 2;

/// Records durably that a contact accepted a rotation, before it is told so.
///
/// Implemented for every `Fn(PeerKey, RotationOffer) -> impl Future<Output = bool>`.
/// `true` means recorded: the contact is moved and answered. `false`, a panic or no
/// result within 3 s answers a refusal and keeps the offer. One accepted offer has one
/// run at a time, and the hook runs again for the same offer after a failure, a stop or
/// a crash, so it must be idempotent. Its future can be dropped at any await, also after
/// it wrote its record, and work it handed to a thread, or a run for a key that was
/// removed meanwhile, can overlap with a later run. So a record is the contact's consent;
/// the contact has moved once [`ServerControl::rotation`](crate::ServerControl::rotation)
/// says `Moved` or the record is restored as `Moved`. It must not block the thread.
pub trait RotationConfirm: Send + Sync + 'static {
    /// Records that `contact` accepted `offer`.
    fn confirm(
        &self,
        contact: PeerKey,
        offer: RotationOffer,
    ) -> Pin<Box<dyn Future<Output = bool> + Send>>;
}

impl<F, Fut> RotationConfirm for F
where
    F: Fn(PeerKey, RotationOffer) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    fn confirm(
        &self,
        contact: PeerKey,
        offer: RotationOffer,
    ) -> Pin<Box<dyn Future<Output = bool> + Send>> {
        Box::pin(self(contact, offer))
    }
}

/// The wall clock of the desk in Unix seconds.
pub(in crate::startup::facade) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Now in Unix seconds; 0 before 1970.
pub(in crate::startup::facade) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The rotation settings of a Server before it starts.
pub(in crate::startup::facade) struct RotationSettings {
    pub(in crate::startup::facade) confirm: Option<Arc<dyn RotationConfirm>>,
    pub(in crate::startup::facade) proof_validity: Duration,
    /// Rotations recorded before a restart.
    pub(in crate::startup::facade) restored: Vec<(PeerKey, RotationOffer, RotationPhase)>,
    /// The rotations of a `Rotator` journal, restored for the listed contacts only.
    pub(in crate::startup::facade) recorded: Vec<(PeerKey, RotationOffer, RotationPhase)>,
    /// Hard-cut contacts, kept out of the allow list at build.
    pub(in crate::startup::facade) cut: Vec<PeerKey>,
    /// `confirm` is the hook of a `Rotator` journal.
    pub(in crate::startup::facade) journal: bool,
    /// The journal hook was replaced afterwards: the build is refused.
    pub(in crate::startup::facade) replaced: bool,
}

impl Default for RotationSettings {
    fn default() -> Self {
        Self {
            confirm: None,
            proof_validity: DEFAULT_PROOF_VALIDITY,
            restored: Vec::new(),
            recorded: Vec::new(),
            cut: Vec::new(),
            journal: false,
            replaced: false,
        }
    }
}

impl fmt::Debug for RotationSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RotationSettings(..)")
    }
}

impl RotationSettings {
    /// The builder rules that need no table.
    pub(in crate::startup::facade) fn validate(&self) -> Result<(), SdkError> {
        if !(Duration::from_secs(1)..=MAX_PROOF_VALIDITY).contains(&self.proof_validity) {
            return Err(SdkError::Setup(
                "rotation_proof_validity must be from 1 second to 1 hour",
            ));
        }
        if self.replaced {
            return Err(SdkError::Setup(
                "rotation_confirm after Rotator::attach would replace the journal hook",
            ));
        }
        if self.confirm.is_none() && !self.restored.is_empty() {
            return Err(SdkError::Setup("restore_rotation needs rotation_confirm"));
        }
        Ok(())
    }

    /// Puts the recorded rotations into the live table, before anything is bound.
    pub(in crate::startup::facade) fn restore_into(
        &self,
        live: &Allowlist,
    ) -> Result<(), SdkError> {
        use crate::network::RotationOfferError as Refused;
        let now = unix_now();
        for &(contact, offer, phase) in &self.restored {
            if live.rotation_of(&contact).is_some() {
                return Err(SdkError::Setup("restore_rotation names one contact twice"));
            }
            live.restore_rotation(contact, offer, phase, now)
                .map_err(|error| {
                    SdkError::Setup(match error {
                        Refused::NotActive => {
                            "restore_rotation names a contact outside the allow list"
                        }
                        Refused::Target => {
                            "restore_rotation target is the Server's or the contact's key"
                        }
                        Refused::RotationId => "restore_rotation rotation id is all zeros",
                        _ => "restore_rotation was refused",
                    })
                })?;
        }
        Ok(())
    }

    /// The desk of one Server; none without a hook, so no contact has a rotation.
    pub(in crate::startup::facade) fn desk(
        &self,
        identity: &Identity,
        live: &Allowlist,
    ) -> Option<Arc<dyn RotationAnswers>> {
        let confirm = Arc::clone(self.confirm.as_ref()?);
        Some(Arc::new(Desk::new(
            identity.clone(),
            live.clone(),
            confirm,
            self.proof_validity,
            Arc::new(unix_now),
        )))
    }
}

/// What a contact signs under [`Domain::Control`] to accept `offer` of the key `old`:
/// the kind byte 2, rotation id, old key, target and its own key.
pub(in crate::startup::facade) fn acceptance_message(
    offer: &RotationOffer,
    old: &PeerKey,
    contact: &PeerKey,
) -> [u8; 113] {
    let mut message = [0_u8; 113];
    message[0] = ACCEPTANCE_KIND;
    message[1..17].copy_from_slice(&offer.rotation_id);
    message[17..49].copy_from_slice(old.as_bytes());
    message[49..81].copy_from_slice(offer.target.as_bytes());
    message[81..].copy_from_slice(contact.as_bytes());
    message
}

/// Answers the control requests of one Server.
pub(in crate::startup::facade) struct Desk {
    identity: Identity,
    contacts: Allowlist,
    confirm: Arc<dyn RotationConfirm>,
    /// Proof validity in whole seconds.
    validity: u64,
    clock: Clock,
}

impl Desk {
    pub(in crate::startup::facade) fn new(
        identity: Identity,
        contacts: Allowlist,
        confirm: Arc<dyn RotationConfirm>,
        validity: Duration,
        clock: Clock,
    ) -> Self {
        Self {
            identity,
            contacts,
            confirm,
            validity: validity.as_secs(),
            clock,
        }
    }

    /// A proof made now for `contact`. An offer is proven only before its window ends and
    /// never beyond it; a moved contact at any time, so that one which lost the answer
    /// learns its target again.
    fn prove(&self, contact: PeerKey) -> Answer {
        let Some((offer, phase)) = self.contacts.rotation_of(&contact) else {
            return Answer::NoRotation;
        };
        let now = (self.clock)();
        let whole = now.saturating_add(self.validity);
        let not_after = match phase {
            RotationPhase::Moved => whole,
            RotationPhase::Offered if now >= offer.window_end => return Answer::WindowClosed,
            RotationPhase::Offered => whole.min(offer.window_end),
        };
        let proof =
            self.identity
                .rotate_to(&offer.target, &contact, offer.rotation_id, now, not_after);
        proof.map_or(Answer::Refused, |proof| Answer::Proof(proof.to_bytes()))
    }

    /// Another id or target than the current one is stale; a signature that is not the
    /// contact's over the current one is refused.
    async fn accept(&self, contact: PeerKey, acceptance: Acceptance, gone: Gone<'_>) -> Answer {
        let current = self.contacts.rotation_of(&contact).filter(|(offer, _)| {
            offer.rotation_id == acceptance.rotation_id
                && *offer.target.as_bytes() == acceptance.new
        });
        let Some((offer, _)) = current else {
            return Answer::Stale;
        };
        let message = acceptance_message(&offer, &PeerKey::of(&self.identity), &contact);
        let signature = Signature::from_bytes(acceptance.signature);
        if !contact.verify(Domain::Control, &message, &signature) {
            return Answer::Refused;
        }
        match self
            .contacts
            .begin_confirmation(&contact, &offer, (self.clock)())
        {
            Confirmation::Settled(answer) => answer,
            Confirmation::Follow(mut leader) => {
                // An abandoned confirmation closes the channel without an answer.
                let settled = async {
                    let answer = leader.wait_for(Option::is_some).await;
                    answer.ok().and_then(|answer| *answer)
                };
                let answer = tokio::select! {
                    biased;
                    answer = settled => answer,
                    () = gone => None,
                };
                answer.unwrap_or(Answer::Refused)
            }
            // The offer of the table: its window end may have changed since the look above.
            Confirmation::Lead(flight, offer) => self.lead(contact, offer, flight).await,
        }
    }

    /// Runs the hook once for this and every follower.
    async fn lead(&self, contact: PeerKey, offer: RotationOffer, flight: Flight) -> Answer {
        let leader = Leader {
            contacts: &self.contacts,
            contact,
            flight,
            settled: false,
        };
        let confirm = Arc::clone(&self.confirm);
        let call = AssertUnwindSafe(async move { confirm.confirm(contact, offer).await });
        let outcome = tokio::time::timeout(CONFIRM_BOUND, call.catch_unwind()).await;
        leader.settle(matches!(outcome, Ok(Ok(true))))
    }
}

impl RotationAnswers for Desk {
    fn answer<'a>(&'a self, peer: PeerKey, request: Request, gone: Gone<'a>) -> AnswerFuture<'a> {
        Box::pin(async move {
            match request {
                Request::AskProof => self.prove(peer),
                Request::Accept(acceptance) => self.accept(peer, acceptance, gone).await,
                Request::AskAddress => Answer::Refused,
            }
        })
    }
}

/// The running confirmation; dropped unsettled (a stop) it leaves the offer outstanding.
struct Leader<'a> {
    contacts: &'a Allowlist,
    contact: PeerKey,
    flight: Flight,
    settled: bool,
}

impl Leader<'_> {
    fn settle(mut self, confirmed: bool) -> Answer {
        self.settled = true;
        let moved = self
            .contacts
            .finish_confirmation(&self.contact, &self.flight, confirmed);
        let answer = match moved {
            None => Answer::Stale,
            Some(true) => Answer::Accepted,
            Some(false) => Answer::Refused,
        };
        self.flight.send_replace(Some(answer));
        answer
    }
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.contacts
                .finish_confirmation(&self.contact, &self.flight, false);
        }
    }
}
