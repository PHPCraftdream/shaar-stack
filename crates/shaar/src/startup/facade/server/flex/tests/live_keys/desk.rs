//! FLEX-L4b desk tests without a network: proofs under a hand-set clock, the
//! acceptance and its confirmation hook.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::FutureExt;
use tokio::sync::{mpsc, oneshot};

use crate::identity::{Identity, PeerKey};
use crate::network::{
    Acceptance, Allowlist, Answer, AnswerFuture, Request, RotationAnswers, RotationOffer,
};
use crate::startup::facade::server::flex::rotation::desk::{CONFIRM_BOUND, Desk, RotationConfirm};
use crate::{
    Domain, KeyAccess, KeyRotationProof, RotationError, RotationOfferError, RotationPhase,
};

const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3600;
const SERVER: u8 = 1;
const A: u8 = 2;
const B: u8 = 3;
const TARGET: u8 = 4;
const SECOND: u8 = 5;

fn identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l4bD");
    seed[4] = tag;
    Identity::from_seed(seed)
}

fn key(tag: u8) -> PeerKey {
    PeerKey::of(&identity(tag))
}

pub(super) fn offer(id: u8, target: PeerKey, window_end: u64) -> RotationOffer {
    RotationOffer {
        rotation_id: [id; 16],
        target,
        window_end,
    }
}

/// The acceptance `contact` sends for `offer` of the key `old`, its signed bytes laid
/// out by hand: the kind 2, the rotation id, the old key, the target and the contact.
pub(super) fn acceptance(contact: &Identity, old: PeerKey, offer: &RotationOffer) -> Request {
    let mut message = vec![2_u8];
    message.extend_from_slice(&offer.rotation_id);
    message.extend_from_slice(old.as_bytes());
    message.extend_from_slice(offer.target.as_bytes());
    message.extend_from_slice(PeerKey::of(contact).as_bytes());
    Request::Accept(Acceptance {
        rotation_id: offer.rotation_id,
        new: *offer.target.as_bytes(),
        signature: *contact.sign(Domain::Control, &message).as_bytes(),
    })
}

/// Every run of the held hook: the test answers it, or drops the reply to refuse.
pub(super) type Runs = mpsc::UnboundedReceiver<(PeerKey, RotationOffer, oneshot::Sender<bool>)>;

pub(super) fn held_hook() -> (impl RotationConfirm, Runs) {
    let (sender, runs) = mpsc::unbounded_channel();
    let hook = move |contact: PeerKey, offer: RotationOffer| {
        let (reply, decision) = oneshot::channel();
        let _ = sender.send((contact, offer, reply));
        async move { decision.await.unwrap_or(false) }
    };
    (hook, runs)
}

/// One desk of the Server over a table that lists the contacts A and B.
struct Fixture {
    table: Allowlist,
    clock: Arc<AtomicU64>,
    desk: Desk,
}

impl Fixture {
    fn new(hook: impl RotationConfirm) -> Self {
        Self::with_validity(hook, Duration::from_secs(300))
    }

    fn with_validity(hook: impl RotationConfirm, validity: Duration) -> Self {
        let table = Allowlist::live(&[key(A), key(B)], 4, key(SERVER), None).expect("table builds");
        let clock = Arc::new(AtomicU64::new(NOW));
        let read = Arc::clone(&clock);
        let desk = Desk::new(
            identity(SERVER),
            table.clone(),
            Arc::new(hook),
            validity,
            Arc::new(move || read.load(Ordering::SeqCst)),
        );
        Self { table, clock, desk }
    }

    fn offer(&self, contact: u8, offer: RotationOffer) {
        self.table
            .offer_rotation(key(contact), offer, NOW)
            .expect("the offer is taken");
    }

    fn at(&self, now: u64) {
        self.clock.store(now, Ordering::SeqCst);
    }

    fn answer(&self, contact: u8, request: Request) -> AnswerFuture<'_> {
        self.desk
            .answer(key(contact), request, Box::pin(std::future::pending()))
    }

    fn accept(&self, contact: u8, offer: &RotationOffer) -> AnswerFuture<'_> {
        let request = acceptance(&identity(contact), key(SERVER), offer);
        self.answer(contact, request)
    }

    async fn ask(&self, contact: u8) -> Answer {
        self.answer(contact, Request::AskProof).await
    }

    async fn proof(&self, contact: u8) -> KeyRotationProof {
        match self.ask(contact).await {
            Answer::Proof(bytes) => KeyRotationProof::from_bytes(&bytes).expect("a proof"),
            other => panic!("expected a proof: {other:?}"),
        }
    }

    fn phase(&self, contact: u8) -> Option<RotationPhase> {
        self.table
            .rotation_of(&key(contact))
            .map(|(_, phase)| phase)
    }

    /// Accepts with the held hook answering `decision`.
    async fn confirm(
        &self,
        contact: u8,
        offer: &RotationOffer,
        runs: &mut Runs,
        decision: bool,
    ) -> Answer {
        let (answer, ()) = tokio::join!(self.accept(contact, offer), async {
            let (from, offered, reply) = runs.recv().await.expect("the hook runs");
            assert_eq!((from, offered), (key(contact), *offer));
            assert_eq!(
                self.phase(contact),
                Some(RotationPhase::Offered),
                "not moved before the hook returns"
            );
            reply.send(decision).expect("the hook waits");
        });
        answer
    }
}

#[tokio::test]
async fn a_proof_is_bound_to_the_asking_contact_and_clamped_to_the_window() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    assert_eq!(fixture.ask(A).await, Answer::NoRotation);
    let current = offer(1, key(TARGET), NOW + HOUR);
    fixture.offer(A, current);
    assert_eq!(fixture.ask(B).await, Answer::NoRotation);

    let proof = fixture.proof(A).await;
    assert_eq!(proof.verify(NOW, &key(SERVER), &key(A)), Ok(()));
    assert_eq!(
        proof.verify(NOW, &key(SERVER), &key(B)),
        Err(RotationError::WrongAudience)
    );
    assert_eq!(proof.old(), key(SERVER));
    assert_eq!(proof.new(), key(TARGET));
    assert_eq!(proof.rotation_id(), [1; 16]);
    assert_eq!((proof.issued_at(), proof.not_after()), (NOW, NOW + 300));

    for (now, not_after) in [
        (NOW + HOUR - 301, NOW + HOUR - 1),
        (NOW + HOUR - 300, NOW + HOUR),
        (NOW + HOUR - 120, NOW + HOUR),
        (NOW + HOUR - 1, NOW + HOUR),
    ] {
        fixture.at(now);
        let proof = fixture.proof(A).await;
        assert_eq!((proof.issued_at(), proof.not_after()), (now, not_after));
    }
    for now in [NOW + HOUR, NOW + HOUR + 1] {
        fixture.at(now);
        assert_eq!(fixture.ask(A).await, Answer::WindowClosed);
        assert_eq!(fixture.accept(A, &current).await, Answer::WindowClosed);
    }
    assert!(runs.try_recv().is_err(), "a late acceptance runs no hook");
    assert_eq!(fixture.phase(A), Some(RotationPhase::Offered));
}

#[tokio::test]
async fn a_proof_lives_as_long_as_configured() {
    for seconds in [1, HOUR] {
        let (hook, _runs) = held_hook();
        let fixture = Fixture::with_validity(hook, Duration::from_secs(seconds));
        fixture.offer(A, offer(1, key(TARGET), NOW + 2 * HOUR));
        assert_eq!(fixture.proof(A).await.not_after(), NOW + seconds);
    }
}

#[tokio::test]
async fn a_confirmed_acceptance_moves_the_contact_and_a_resend_runs_no_hook() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    let current = offer(1, key(TARGET), NOW + 60);
    fixture.offer(A, current);
    fixture.offer(B, current);

    let answer = fixture.confirm(A, &current, &mut runs, true).await;
    assert_eq!(answer, Answer::Accepted);
    assert_eq!(fixture.phase(A), Some(RotationPhase::Moved));
    assert_eq!(fixture.phase(B), Some(RotationPhase::Offered));
    for now in [NOW, NOW + 60, NOW + 10_000] {
        fixture.at(now);
        assert_eq!(fixture.accept(A, &current).await, Answer::Accepted);
    }
    assert!(runs.try_recv().is_err(), "a resend runs no hook");
}

#[tokio::test]
async fn a_moved_contact_is_proven_after_the_window_and_an_offered_one_is_not() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    let current = offer(1, key(TARGET), NOW + 60);
    fixture.offer(A, current);
    fixture.offer(B, current);
    let answer = fixture.confirm(A, &current, &mut runs, true).await;
    assert_eq!(answer, Answer::Accepted);
    for now in [NOW + 59, NOW + 60, NOW + 10_000] {
        fixture.at(now);
        let proof = fixture.proof(A).await;
        assert_eq!(proof.verify(now, &key(SERVER), &key(A)), Ok(()));
        assert_eq!((proof.new(), proof.rotation_id()), (key(TARGET), [1; 16]));
        assert_eq!(
            (proof.issued_at(), proof.not_after()),
            (now, now + 300),
            "the normal validity, no clamp to the window"
        );
    }
    for now in [NOW + 60, NOW + 10_000] {
        fixture.at(now);
        assert_eq!(fixture.ask(B).await, Answer::WindowClosed);
    }

    // A move restored after a restart, its window long over.
    let restored = offer(2, key(SECOND), NOW - HOUR);
    fixture
        .table
        .restore_rotation(key(B), restored, RotationPhase::Moved, NOW)
        .expect("restored");
    fixture.at(NOW);
    let proof = fixture.proof(B).await;
    assert_eq!(proof.verify(NOW, &key(SERVER), &key(B)), Ok(()));
    assert_eq!((proof.new(), proof.rotation_id()), (key(SECOND), [2; 16]));
    assert_eq!(proof.not_after(), NOW + 300);
}

/// The answer and the state after an acceptance whose hook is `hook`.
async fn assert_refused(hook: impl RotationConfirm) {
    let fixture = Fixture::new(hook);
    let current = offer(1, key(TARGET), NOW + 60);
    fixture.offer(A, current);
    assert_eq!(fixture.accept(A, &current).await, Answer::Refused);
    assert_eq!(fixture.phase(A), Some(RotationPhase::Offered));
    assert_eq!(fixture.proof(A).await.new(), key(TARGET));
}

async fn failing_write() -> bool {
    panic!("the confirmation hook fails")
}

#[tokio::test(start_paused = true)]
async fn a_hook_that_fails_panics_or_stays_silent_refuses_and_keeps_the_offer() {
    assert_refused(|_: PeerKey, _: RotationOffer| std::future::ready(false)).await;
    assert_refused(|_: PeerKey, _: RotationOffer| failing_write()).await;
    let started = tokio::time::Instant::now();
    assert_refused(|_: PeerKey, _: RotationOffer| std::future::pending::<bool>()).await;
    assert!(started.elapsed() >= CONFIRM_BOUND);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the refusal comes before the client stops waiting"
    );
}

#[tokio::test]
async fn a_refused_acceptance_can_be_sent_again() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    let current = offer(1, key(TARGET), NOW + 60);
    fixture.offer(A, current);
    let answer = fixture.confirm(A, &current, &mut runs, false).await;
    assert_eq!(answer, Answer::Refused);
    let answer = fixture.confirm(A, &current, &mut runs, true).await;
    assert_eq!(answer, Answer::Accepted);
}

#[tokio::test]
async fn stale_and_forged_acceptances_change_nothing() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    let old = offer(1, key(TARGET), NOW + 60);
    assert_eq!(fixture.accept(A, &old).await, Answer::Stale, "no offer");
    fixture.offer(A, old);
    let current = offer(2, key(SECOND), NOW + 60);
    fixture.offer(A, current);
    assert_eq!(fixture.accept(A, &old).await, Answer::Stale, "old id");
    let wrong_target = offer(2, key(TARGET), NOW + 60);
    assert_eq!(fixture.accept(A, &wrong_target).await, Answer::Stale);

    let by_another = acceptance(&identity(B), key(SERVER), &current);
    assert_eq!(fixture.answer(A, by_another).await, Answer::Refused);
    let for_another_key = acceptance(&identity(A), key(TARGET), &current);
    assert_eq!(fixture.answer(A, for_another_key).await, Answer::Refused);
    // B holds the same offer and replays what A signed.
    fixture.offer(B, current);
    let replayed = acceptance(&identity(A), key(SERVER), &current);
    assert_eq!(fixture.answer(B, replayed).await, Answer::Refused);

    assert!(runs.try_recv().is_err(), "no hook ran");
    assert_eq!(fixture.phase(A), Some(RotationPhase::Offered));
    assert_eq!(fixture.phase(B), Some(RotationPhase::Offered));
}

/// Polls once, so that the future runs until it has to wait.
fn start(future: &mut (impl Future<Output = Answer> + Unpin)) {
    assert!(future.now_or_never().is_none(), "the answer waits");
}

#[tokio::test]
async fn equal_concurrent_acceptances_share_one_hook_run() {
    for (decision, expected, phase) in [
        (true, Answer::Accepted, RotationPhase::Moved),
        (false, Answer::Refused, RotationPhase::Offered),
    ] {
        let (hook, mut runs) = held_hook();
        let fixture = Fixture::new(hook);
        let current = offer(1, key(TARGET), NOW + 60);
        fixture.offer(A, current);
        let mut first = fixture.accept(A, &current);
        let mut second = fixture.accept(A, &current);
        start(&mut first);
        start(&mut second);
        let (_, _, reply) = runs.try_recv().expect("one hook run");
        assert!(runs.try_recv().is_err(), "the second waits for the first");
        assert_eq!(
            fixture
                .table
                .offer_rotation(key(A), offer(2, key(SECOND), NOW + 60), NOW),
            Err(RotationOfferError::Confirming)
        );
        assert_eq!(
            fixture.table.offer_rotation(key(A), current, NOW),
            Ok(()),
            "the same offer again is harmless"
        );
        reply.send(decision).expect("the hook waits");
        assert_eq!(tokio::join!(first, second), (expected, expected));
        assert!(runs.try_recv().is_err());
        assert_eq!(fixture.phase(A), Some(phase));
    }
}

#[tokio::test]
async fn an_abandoned_confirmation_leaves_the_offer_for_a_retry() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    let current = offer(1, key(TARGET), NOW + 60);
    fixture.offer(A, current);
    let mut first = fixture.accept(A, &current);
    let mut second = fixture.accept(A, &current);
    start(&mut first);
    start(&mut second);
    let (_, _, reply) = runs.try_recv().expect("one hook run");
    drop(first);
    assert_eq!(second.await, Answer::Refused);
    assert!(reply.send(true).is_err(), "the hook future is gone");
    assert_eq!(fixture.phase(A), Some(RotationPhase::Offered));
    let answer = fixture.confirm(A, &current, &mut runs, true).await;
    assert_eq!(answer, Answer::Accepted);
}

#[tokio::test]
async fn a_removed_or_refused_key_is_never_moved() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    let current = offer(1, key(TARGET), NOW + 60);
    fixture.offer(A, current);
    let mut pending = fixture.accept(A, &current);
    start(&mut pending);
    let (_, _, reply) = runs.try_recv().expect("the hook runs");
    fixture.table.remove(key(A), false).expect("removed");
    reply.send(true).expect("the hook waits");
    assert_eq!(pending.await, Answer::Stale);
    assert_eq!(fixture.phase(A), None);

    fixture.table.allow(key(A)).expect("re-added");
    assert_eq!(fixture.ask(A).await, Answer::NoRotation);
    fixture.offer(A, current);
    fixture
        .table
        .set_access(key(A), KeyAccess::Refused)
        .expect("refused");
    assert_eq!(fixture.accept(A, &current).await, Answer::Refused);
    assert!(runs.try_recv().is_err());
    assert_eq!(fixture.phase(A), Some(RotationPhase::Offered));
}

/// A repeated acceptance whose connection is gone stops waiting, and the hook goes on.
#[tokio::test]
async fn a_follower_ends_with_its_connection_and_the_leader_goes_on() {
    let (hook, mut runs) = held_hook();
    let fixture = Fixture::new(hook);
    let current = offer(1, key(TARGET), NOW + HOUR);
    fixture.offer(A, current);
    let mut leading = fixture.accept(A, &current);
    assert!(leading.as_mut().now_or_never().is_none());
    let (_, seen, reply) = runs.recv().await.expect("the hook runs");
    assert_eq!(seen, current);
    let (leave, left) = oneshot::channel::<()>();
    let request = acceptance(&identity(A), key(SERVER), &current);
    let gone = Box::pin(async {
        let _ = left.await;
    });
    let mut following = fixture.desk.answer(key(A), request, gone);
    assert!(following.as_mut().now_or_never().is_none());
    drop(leave);
    assert_eq!(following.await, Answer::Refused);
    reply.send(true).expect("the hook still waits");
    assert_eq!(leading.await, Answer::Accepted);
}
