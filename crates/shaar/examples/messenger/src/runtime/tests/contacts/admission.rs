//! When a host is told: an admission waits for the accept in force to be saved, a block or a
//! removal cuts at once and is answered once saved.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::identity::Identity;
use shaar::{PeerKey, ServingState};

use super::super::scripted::{Call, ScriptNet};
use super::super::{App, TestJournal, TestKeys};
use super::{
    HOME, Stage, accept, add, app_on, app_with, block, contacts_body, decoded, host_of, listed,
    page_address, peer, preview_of, put, refused, remove, rename, saved, sorted, view,
};
use crate::bridge::{Action, ContactState, ErrorCode, Event, Grouping};
use crate::core::contacts::{self, ContactPhase, TrustState};
use crate::core::state::{self, Model};
use crate::runtime::data::MemoryPicker;
use crate::runtime::{MAX_GATED_EFFECTS, MAX_UNSAVED};

#[tokio::test]
async fn a_host_gets_what_changed_while_the_address_was_down_or_starting() {
    let mut stage = Stage::new(|model| {
        for index in 1..=4 {
            put(model, u64::from(index), peer(index), TrustState::Pending);
        }
    })
    .await;
    // Stopped: the commands change the list only.
    for contact in 1..=3 {
        stage.send(accept(1, contact));
    }
    let started_with = stage.bench.admitted_keys(HOME);
    assert_eq!(started_with, [peer(1), peer(2), peer(3)]);
    // Starting: the host exists and the owner does not have it yet.
    let host = stage.started(&started_with, false).await;
    stage.send(block(1, 1));
    stage.send(remove(1, 2));
    stage.send(accept(1, 4));
    assert_eq!(stage.allowed(), sorted(started_with.clone()));

    assert!(stage.bench.arrive(HOME, host, &started_with).is_empty());
    assert_eq!(stage.allowed(), sorted(vec![peer(3), peer(4)]));
}

#[tokio::test]
async fn an_admission_and_the_answer_to_a_block_wait_for_the_journal() {
    let mut stage = Stage::new(|model| put(model, 1, peer(1), TrustState::Pending)).await;
    let host = stage.started(&[], false).await;
    stage.bench.host(HOME, host);
    stage.journal.held.store(true, SeqCst);
    let (request, events) = stage.send(accept(1, 1));
    let active = view(1, "Bob", peer(1), ContactState::Active);
    assert_eq!(events, [listed(request, 1, vec![active])]);
    assert!(stage.allowed().is_empty());
    stage.journal.release();
    assert!(stage.bench.settle().is_empty());
    assert_eq!(stage.allowed(), [peer(1)]);

    stage.journal.held.store(true, SeqCst);
    let (first, events) = stage.send(block(1, 1));
    assert!(events.is_empty(), "not answered before it is saved");
    assert!(stage.allowed().is_empty(), "cut before it is saved");
    // An admission that a block overtakes is not carried out.
    stage.send(accept(1, 1));
    let (second, events) = stage.send(block(1, 1));
    assert!(events.is_empty());
    stage.journal.release();
    let blocked = view(1, "Bob", peer(1), ContactState::Blocked);
    assert_eq!(
        decoded(stage.bench.settle()),
        [
            listed(first, 1, vec![blocked.clone()]),
            listed(second, 1, vec![blocked]),
        ]
    );
    assert!(stage.allowed().is_empty());
}

#[tokio::test]
async fn an_added_contact_is_active_at_once_and_admitted_once_saved() {
    let mut stage = Stage::new(|_| {}).await;
    let host = stage.started(&[], false).await;
    stage.bench.host(HOME, host);
    stage.journal.held.store(true, SeqCst);
    let (request, events) = stage.send(add(1, peer(1), "Bob"));
    let active = view(1, "Bob", peer(1), ContactState::Active);
    assert_eq!(events, [listed(request, 1, vec![active])]);
    assert!(stage.allowed().is_empty());
    stage.journal.release();
    stage.bench.settle();
    assert_eq!(stage.allowed(), [peer(1)]);
}

#[tokio::test(start_paused = true)]
async fn a_cut_contact_is_shown_retired_also_when_added_again() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    saved(&keys, &journal, 1, |model| {
        put(model, 1, peer(1), TrustState::Accepted);
        put(model, 2, peer(2), TrustState::Accepted);
        let cut = state::Command::CutKey {
            address: HOME,
            key: peer(1),
        };
        model.apply(cut).expect("the key is cut");
    })
    .await;
    let mut app = app_on(ScriptNet::default(), MemoryPicker::default(), keys, journal);
    let kept = view(2, "Bob", peer(2), ContactState::Active);
    let (_, events) = app.ask(Action::PageReady).await;
    let gone = view(1, "Bob", peer(1), ContactState::Retired);
    let both = contacts_body(1, vec![gone, kept.clone()]);
    assert!(events.contains(&Event::push(both)), "{events:?}");

    app.ask(remove(1, 1)).await;
    let (request, events) = app.ask(add(1, peer(1), "Bob")).await;
    let again = view(3, "Bob", peer(1), ContactState::Retired);
    let answer = listed(request, 1, vec![kept, again]);
    assert!(events.contains(&answer), "{events:?}");
}

#[tokio::test]
async fn an_older_accept_never_admits_a_newer_one() {
    let mut stage = Stage::new(|model| put(model, 1, peer(1), TrustState::Pending)).await;
    let host = stage.started(&[], false).await;
    stage.journal.held.store(true, SeqCst);
    stage.send(accept(1, 1));
    let first = stage.journal.revision();
    // The host comes up now and takes the waiting accept over, by the same rule.
    assert!(stage.bench.arrive(HOME, host, &[]).is_empty());
    stage.send(block(1, 1));
    let blocked = stage.journal.revision();
    stage.send(accept(1, 1));

    stage.journal.release_to(first);
    assert!(stage.bench.settle().is_empty());
    assert!(stage.allowed().is_empty());
    stage.journal.release_to(blocked);
    assert_eq!(stage.bench.settle().len(), 1, "the block is answered");
    assert!(stage.allowed().is_empty());
    stage.journal.release();
    stage.bench.settle();
    assert_eq!(stage.allowed(), [peer(1)]);
}

#[tokio::test(start_paused = true)]
async fn a_journal_far_behind_takes_nothing_new_and_refuses_no_block_or_removal() {
    let (mut app, _) = app_with(ScriptNet::default(), 1).await;
    app.ask(add(1, peer(1), "Bob")).await;
    app.ask(add(1, peer(2), "Eve")).await;
    app.journal.held.store(true, SeqCst);
    // Each rename is one unsaved revision.
    for number in 1..=MAX_UNSAVED {
        app.ask(rename(1, 1, &format!("n{number}"))).await;
    }
    for new in [accept(1, 1), add(1, peer(3), "Eli"), rename(1, 1, "late")] {
        let (request, events) = app.ask(new).await;
        assert_eq!(events, [refused(request, ErrorCode::LimitExceeded)]);
    }

    // Answered at once, with the error that says it is not saved.
    let name = format!("n{MAX_UNSAVED}");
    let blocked = view(1, &name, peer(1), ContactState::Blocked);
    let second = view(2, "Eve", peer(2), ContactState::Active);
    let not_saved = Event::push_error(ErrorCode::Internal);
    let (request, events) = app.ask(block(1, 1)).await;
    let both = listed(request, 1, vec![blocked.clone(), second]);
    assert_eq!(events, [both, not_saved.clone()]);
    let (request, events) = app.ask(remove(1, 2)).await;
    assert_eq!(events, [listed(request, 1, vec![blocked]), not_saved]);

    app.journal.release();
    app.quiet().await;
    let (request, events) = app.ask(rename(1, 1, "late")).await;
    let late = view(1, "late", peer(1), ContactState::Blocked);
    assert_eq!(events, [listed(request, 1, vec![late])]);
}

#[tokio::test(start_paused = true)]
async fn a_repeated_accept_waits_for_nothing() {
    let (mut app, _) = app_with(ScriptNet::default(), 1).await;
    app.ask(add(1, peer(1), "Bob")).await;
    app.journal.held.store(true, SeqCst);
    // Were each one to wait, the owner would stop reading before the last.
    for _ in 0..=MAX_GATED_EFFECTS {
        let (request, events) = app.ask(accept(1, 1)).await;
        let active = view(1, "Bob", peer(1), ContactState::Active);
        assert_eq!(events, [listed(request, 1, vec![active])]);
    }
    app.journal.release();
}

#[tokio::test]
async fn a_failing_host_call_does_not_undo_the_command() {
    let mut stage = Stage::new(|model| put(model, 1, peer(1), TrustState::Accepted)).await;
    let host = stage.started(&[peer(1)], false).await;
    stage.bench.host(HOME, host);
    // A host that is ending refuses every change: nothing to report.
    stage
        .net
        .drive(PeerKey::of(&stage.own), ServingState::Stopped);
    let (request, events) = stage.send(block(1, 1));
    let blocked = view(1, "Bob", peer(1), ContactState::Blocked);
    assert_eq!(events, [listed(request, 1, vec![blocked])]);
    let (request, events) = stage.send(accept(1, 1));
    let active = view(1, "Bob", peer(1), ContactState::Active);
    assert_eq!(events, [listed(request, 1, vec![active.clone()])]);

    // A host with no room, as none of this owner's network would be.
    let small = ScriptNet::with_capacity(0);
    let host = host_of(&small, stage.own.clone(), &[], false).await;
    stage.bench.host(HOME, host);
    let (request, events) = stage.send(accept(1, 1));
    assert_eq!(
        events,
        [
            listed(request, 1, vec![active]),
            Event::push_error(ErrorCode::LimitExceeded),
        ]
    );
}

#[tokio::test]
async fn without_a_journal_keys_are_still_cut_and_none_is_admitted() {
    let mut stage = Stage::new(|model| {
        put(model, 1, peer(1), TrustState::Accepted);
        put(model, 2, peer(2), TrustState::Accepted);
        put(model, 3, peer(3), TrustState::Pending);
    })
    .await;
    let host = stage.started(&[peer(1), peer(2)], false).await;
    stage.bench.host(HOME, host);
    stage.journal.lose();
    let lost = Event::push_error(ErrorCode::Internal);
    assert_eq!(decoded(stage.bench.settle()), std::slice::from_ref(&lost));
    for action in [accept(1, 3), add(1, peer(4), "Dan")] {
        let (request, events) = stage.send(action);
        assert_eq!(events, [refused(request, ErrorCode::Internal)]);
    }
    let (request, events) = stage.send(block(1, 1));
    let blocked = view(1, "Bob", peer(1), ContactState::Blocked);
    let second = view(2, "Bob", peer(2), ContactState::Active);
    let third = view(3, "Bob", peer(3), ContactState::Pending);
    let shown = listed(request, 1, vec![blocked.clone(), second, third.clone()]);
    assert_eq!(events, [shown, lost.clone()]);
    assert_eq!(stage.allowed(), [peer(2)]);
    let (request, events) = stage.send(remove(1, 2));
    assert_eq!(events, [listed(request, 1, vec![blocked, third]), lost]);
    assert!(stage.allowed().is_empty());
}

#[tokio::test]
async fn a_removal_that_is_lost_before_it_is_saved_is_reported() {
    let mut stage = Stage::new(|model| put(model, 1, peer(1), TrustState::Accepted)).await;
    let host = stage.started(&[peer(1)], false).await;
    stage.bench.host(HOME, host);
    stage.journal.held.store(true, SeqCst);
    let (request, events) = stage.send(remove(1, 1));
    assert!(events.is_empty());
    assert!(stage.allowed().is_empty());
    stage.journal.lose();
    assert_eq!(
        decoded(stage.bench.settle()),
        [
            listed(request, 1, Vec::new()),
            Event::push_error(ErrorCode::Internal),
        ]
    );
}

/// Contacts 1 and 2, both accepted and redirecting.
fn redirecting(model: &mut Model) {
    for id in 1..=2 {
        put(model, id, peer(id as u8), TrustState::Accepted);
        let contact = contacts::ContactId::new(id);
        model
            .apply(state::Command::BeginRedirect { contact })
            .expect("the redirect begins");
    }
}

#[tokio::test]
async fn a_redirecting_contact_is_cut_by_a_block_and_by_a_removal() {
    let mut stage = Stage::new(redirecting).await;
    let both = [peer(1), peer(2)];
    let host = stage.started(&both, false).await;
    stage.bench.host(HOME, host);
    let (request, events) = stage.send(accept(1, 1));
    assert_eq!(events, [refused(request, ErrorCode::ContactBusy)]);
    let (request, events) = stage.send(preview_of(&[1], Grouping::OneNewKey));
    assert_eq!(events, [refused(request, ErrorCode::RotationRefused)]);
    let (request, events) = stage.send(rename(1, 1, "Robert"));
    let moving = view(1, "Robert", peer(1), ContactState::Redirecting);
    let other = view(2, "Bob", peer(2), ContactState::Redirecting);
    assert_eq!(events, [listed(request, 1, vec![moving, other.clone()])]);
    assert_eq!(stage.allowed(), sorted(both.to_vec()));

    let (request, events) = stage.send(block(1, 1));
    let blocked = view(1, "Robert", peer(1), ContactState::Blocked);
    assert_eq!(events, [listed(request, 1, vec![blocked.clone(), other])]);
    assert_eq!(stage.allowed(), [peer(2)]);
    let (request, events) = stage.send(remove(1, 2));
    assert_eq!(events, [listed(request, 1, vec![blocked])]);
    assert!(stage.allowed().is_empty());

    let model = stage.journal.saved().await.model.expect("a model is saved");
    assert_eq!(model.contacts.len(), 1);
    assert_eq!(model.contacts[0].trust, TrustState::Blocked);
    assert_eq!(model.contacts[0].phase, ContactPhase::Active);
}

/// A second key of contact `id`.
fn add_key(model: &mut Model, id: u64, key: PeerKey) {
    let contact = contacts::ContactId::new(id);
    model
        .apply(state::Command::AddKey { contact, key })
        .expect("the key is added");
}

fn start(address: u64) -> Action {
    Action::AddressStart {
        address_id: page_address(address),
    }
}

/// A runtime with `addresses` saved addresses, all of them serving.
async fn serving(
    net: &ScriptNet,
    addresses: u64,
    shape: impl FnOnce(&mut Model),
) -> (App, Vec<Identity>) {
    let keys = std::sync::Arc::<TestKeys>::default();
    let journal = std::sync::Arc::<TestJournal>::default();
    let own = saved(&keys, &journal, addresses, shape).await;
    let mut app = app_on(net.clone(), MemoryPicker::default(), keys, journal);
    app.ask(Action::PageReady).await;
    for address in 1..=addresses {
        app.ask(start(address)).await;
    }
    (app, own)
}

#[tokio::test(start_paused = true)]
async fn every_key_of_a_contact_is_admitted_cut_and_counted() {
    let net = ScriptNet::with_capacity(3);
    let (mut app, own) = serving(&net, 1, |model| {
        put(model, 1, peer(1), TrustState::Pending);
        add_key(model, 1, peer(2));
        put(model, 2, peer(3), TrustState::Pending);
        add_key(model, 2, peer(4));
        put(model, 3, peer(5), TrustState::Pending);
    })
    .await;
    let host = PeerKey::of(&own[0]);

    app.ask(accept(1, 1)).await;
    assert_eq!(net.allowed(host), sorted(vec![peer(1), peer(2)]));
    // Two more keys do not fit into one free place.
    let (request, events) = app.ask(accept(1, 2)).await;
    assert_eq!(events, [refused(request, ErrorCode::LimitExceeded)]);
    app.ask(accept(1, 3)).await;
    assert_eq!(net.allowed(host), sorted(vec![peer(1), peer(2), peer(5)]));
    app.ask(block(1, 1)).await;
    assert_eq!(net.allowed(host), [peer(5)]);
    app.ask(accept(1, 2)).await;
    assert_eq!(net.allowed(host), sorted(vec![peer(3), peer(4), peer(5)]));
}

#[tokio::test(start_paused = true)]
async fn an_accept_and_a_block_reach_their_own_address_only() {
    let net = ScriptNet::default();
    let (mut app, own) = serving(&net, 2, |_| {}).await;
    let admitted = || {
        let allowed = |index: usize| net.allowed(PeerKey::of(&own[index]));
        (allowed(0), allowed(1))
    };
    // The same key as a contact of each address.
    let one = vec![peer(1)];
    app.ask(add(1, peer(1), "Bob")).await;
    assert_eq!(admitted(), (one.clone(), Vec::new()));
    app.ask(add(2, peer(1), "Bob")).await;
    assert_eq!(admitted(), (one.clone(), one.clone()));
    app.ask(block(1, 1)).await;
    assert_eq!(admitted(), (Vec::new(), one.clone()));
    app.ask(accept(1, 1)).await;
    app.ask(block(2, 2)).await;
    assert_eq!(admitted(), (one, Vec::new()));
}

/// Without it a change of keys that still runs would admit the contact on another address.
#[tokio::test(start_paused = true)]
async fn a_block_and_a_removal_reach_every_host_that_does_not_admit_the_contact() {
    let net = ScriptNet::default();
    let (mut app, own) = serving(&net, 2, |model| {
        put(model, 1, peer(1), TrustState::Accepted);
        put(model, 2, peer(2), TrustState::Accepted);
        put(model, 3, peer(3), TrustState::Accepted);
    })
    .await;
    // The third key is a contact of the other address too: that one keeps it.
    app.ask(add(2, peer(3), "Cat")).await;
    app.ask(accept(2, 4)).await;
    app.ask(block(1, 1)).await;
    app.ask(remove(1, 2)).await;
    app.ask(block(1, 3)).await;
    let (home, other) = (PeerKey::of(&own[0]), PeerKey::of(&own[1]));
    let calls = net.calls();
    let removed = |host, key| calls.contains(&Call::Remove { host, key });
    for gone in [peer(1), peer(2)] {
        assert!(removed(home, gone) && removed(other, gone));
    }
    assert!(removed(home, peer(3)));
    assert!(
        !removed(other, peer(3)),
        "admitted there by its own contact"
    );
}
