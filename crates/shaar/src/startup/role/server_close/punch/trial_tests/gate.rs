//! The own hard side of a lane and the right to run one.

use super::*;
use crate::startup::resources::SharedResources;

/// The only case on the gate of the program: every other composition that runs a trial has a
/// gate of its own.
#[tokio::test]
async fn two_compositions_of_one_program_share_the_right() {
    let (one, two) = (
        SharedResources::detached_for_tests(),
        SharedResources::detached_for_tests(),
    );
    let right = one.offer_right([1; 32]).expect("a free gate");
    assert!(two.answer_right([2; 32]).is_none() && two.offer_right([2; 32]).is_none());
    drop(right);
    assert!(two.answer_right([2; 32]).is_some());
}

#[tokio::test(start_paused = true)]
async fn an_own_hard_offer_needs_the_right_and_holds_it_while_its_trial_runs() {
    let contact = *public(&identity(1)).as_bytes();
    let other = *public(&identity(2)).as_bytes();
    let book = TrialBook::default();
    let trials = LaneTrials::new();
    let (script, ended) = endless();
    let ground = Scripted::new(Role::Hard, script);
    let hard = ground.hard.clone();
    let offers = LaneOffers::new(
        book.clone(),
        members(&[contact]),
        AdmissionGate::new(),
        trials.clone(),
    );
    let mut dial = SprayDial::for_lane(ground, offers);
    let mut model = Model::new(true);

    let answered = hard.answer(OWN, other).expect("a free gate");
    assert!(!attempt(&mut dial, &mut model, contact, 1).await);
    assert_eq!(model.offers(), 0);
    assert!(book.is_free());
    drop(answered);

    assert!(attempt(&mut dial, &mut model, contact, 2).await);
    assert_eq!(model.offers(), 1);
    assert!(hard.answer(OWN, other).is_none(), "the own trial holds it");
    trials.abort();
    until(|| ended.load(Ordering::SeqCst)).await;
    until(|| hard.is_free()).await;
}
