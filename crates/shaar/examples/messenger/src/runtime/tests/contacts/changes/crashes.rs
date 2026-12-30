//! What a run finds after one that broke off between the steps of a key change, and without
//! a journal it can read. The store folder, the SDK's journal and the loopback network are
//! real; what the broken run did is done here by hand.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::PeerKey;
use shaar::identity::Identity;

use super::super::super::{App, TestJournal, TestKeys, key, within};
use super::super::rotation::{
    Folder, WINDOW, dialed, errors, gone, net_over, opened, plan, raw_peer, serving, upto,
};
use super::super::{named, page_address, page_contact, put, saved};
use super::{
    Gate, Plain, accept_move, again, all_serving, host, left, moved, offered, page, redirecting,
    refused_by, run_over, run_with, running, served_by, until,
};
use crate::bridge::{
    Action, AddressState, ContactState, ErrorCode, EventBody, Grouping, MessageText,
};
use crate::core::contacts::{ContactId, TrustState};
use crate::core::state::{self, Model};
use crate::runtime::data::{Journal, KeyStore};
use crate::runtime::net::{Directory, Host, SdkNet};

/// Waits for both addresses to serve; contact 1 then moves to the second one.
async fn completes(app: &mut App, directory: &Directory, contact: u8, case: u8, own: &[Identity]) {
    let (source, target) = (PeerKey::of(&own[0]), PeerKey::of(&own[1]));
    until(app, |body| all_serving(body, 2)).await;
    let peer = raw_peer(case, contact, source).await;
    assert_eq!(accept_move(&peer, directory, source).await, target);
    let moved = moved(app, 1).await;
    assert_eq!(moved[&page_contact(1)], page_address(2));
    drop(served_by(&peer, dialed(directory, target)).await);
    refused_by(&peer, dialed(directory, source)).await;
    gone(peer).await;
}

#[tokio::test]
async fn keys_that_no_step_used_are_not_seen() {
    let folder = Folder::new();
    let contact = key(110, 11);
    left(&folder, 1, contact, |_| {}).await;
    let store = folder.reopened();
    for _ in 0..2 {
        store.keys().create().await.expect("the key is made");
    }
    drop(store);
    let mut app = again(&folder, &Directory::default());
    let (mut up, mut empty) = (false, false);
    until(&mut app, |body| {
        up |= all_serving(body, 1);
        if let EventBody::Rotations(view) = body {
            assert!(view.items.is_empty());
            empty = true;
        }
        up && empty
    })
    .await;
    within(app.handle.shutdown()).await;
}

/// The break between the record of a change and the save of its addresses: the model says
/// nothing of a journal yet.
#[tokio::test]
async fn a_rotation_whose_addresses_were_never_saved_is_cancelled_and_forgotten() {
    let folder = Folder::new();
    let contact = key(111, 11);
    let own = left(&folder, 1, contact, |_| {}).await;
    let source = PeerKey::of(&own[0]);
    let store = folder.reopened();
    let (net, _) = net_over(&store, &Directory::default());
    let rotations = opened(&net).await;
    let orphan = plan(source, contact, key(111, 2));
    let orphan = within(rotations.begin(orphan, WINDOW))
        .await
        .expect("begun");
    within(rotations.close()).await;
    drop((net, store));

    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    until(&mut app, |body| all_serving(body, 1)).await;
    // Nothing holds the contact: a new change takes it.
    app.send(Action::RotationStart {
        address_id: page_address(1),
        chosen: vec![page_contact(1)],
        grouping: Grouping::PerContact,
    });
    offered(&mut app, 1).await;
    within(app.handle.shutdown()).await;
    let store = folder.reopened();
    let journal = store.journal().expect("the journal opens");
    let saved = within(journal.load()).await.expect("the model is read");
    let flagged = saved.model.is_some_and(|model| model.rotations_expected);
    assert!(flagged, "saved with the new address");
    within(journal.finish()).await;
    let (net, _) = net_over(&store, &directory);
    let rotations = opened(&net).await;
    let view = rotations.view();
    assert_eq!(view.len(), 1, "the orphan is gone");
    assert_ne!(view[0].id, orphan);
    within(rotations.close()).await;
}

#[tokio::test]
async fn a_saved_change_that_was_not_offered_is_advanced_once_the_hosts_are_up() {
    let folder = Folder::new();
    let contact = key(112, 11);
    let own = left(&folder, 2, contact, redirecting).await;
    let store = folder.reopened();
    let (net, _) = net_over(&store, &Directory::default());
    let rotations = opened(&net).await;
    let change = plan(PeerKey::of(&own[0]), contact, PeerKey::of(&own[1]));
    within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.close()).await;
    drop((net, store));

    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    offered(&mut app, 1).await;
    let (source, target) = (PeerKey::of(&own[0]), PeerKey::of(&own[1]));
    let peer = raw_peer(112, 11, source).await;
    assert_eq!(accept_move(&peer, &directory, source).await, target);
    let moved = moved(&mut app, 1).await;
    assert_eq!(moved[&page_contact(1)], page_address(2));
    drop(served_by(&peer, dialed(&directory, target)).await);
    refused_by(&peer, dialed(&directory, source)).await;
    gone(peer).await;
    within(app.handle.shutdown()).await;
}

#[tokio::test]
async fn an_offer_that_never_reached_the_source_is_there_after_the_start() {
    let folder = Folder::new();
    let contact = key(113, 11);
    let own = left(&folder, 2, contact, redirecting).await;
    let store = folder.reopened();
    let (net, _) = net_over(&store, &Directory::default());
    let rotations = opened(&net).await;
    // Only the target runs: the record takes the offer, no source does.
    let target = host(&net, &own[1], contact).await;
    let change = plan(PeerKey::of(&own[0]), contact, PeerKey::of(&own[1]));
    let id = within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.advance(id)).await.expect("recorded");
    within(target.join()).await.expect("the host joins");
    within(rotations.close()).await;
    drop((net, store));

    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    completes(&mut app, &directory, 11, 113, &own).await;
    within(app.handle.shutdown()).await;
}

#[tokio::test]
async fn a_move_that_only_the_journal_has_is_made_at_the_start_and_told_again() {
    let folder = Folder::new();
    let contact = key(114, 11);
    let own = left(&folder, 2, contact, redirecting).await;
    let (source, target) = (PeerKey::of(&own[0]), PeerKey::of(&own[1]));
    let store = folder.reopened();
    let directory = Directory::default();
    let (net, _) = net_over(&store, &directory);
    let rotations = opened(&net).await;
    let old = host(&net, &own[0], contact).await;
    let new = host(&net, &own[1], contact).await;
    let change = plan(source, contact, target);
    let id = within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.advance(id)).await.expect("advanced");
    let peer = raw_peer(114, 11, source).await;
    // Its answer is taken as lost: the contact asks again below.
    accept_move(&peer, &directory, source).await;
    gone(peer).await;
    within(old.join()).await.expect("the host joins");
    within(new.join()).await.expect("the host joins");
    within(rotations.close()).await;
    drop((net, store));

    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    let (mut up, mut listed) = (false, false);
    until(&mut app, |body| {
        up |= all_serving(body, 2);
        listed |= matches!(body, EventBody::Contacts(view)
            if view.address_id == page_address(2)
                && view.contacts.iter().any(|found| found.id == page_contact(1)
                    && found.state == ContactState::Active));
        up && listed
    })
    .await;
    let peer = raw_peer(114, 11, source).await;
    assert_eq!(accept_move(&peer, &directory, source).await, target);
    drop(served_by(&peer, dialed(&directory, target)).await);
    refused_by(&peer, dialed(&directory, source)).await;
    gone(peer).await;
    within(app.handle.shutdown()).await;
}

/// The model expects a journal only once it is saved with the addresses of a first change:
/// a run that breaks off while the journal writes its first record leaves none expected.
#[tokio::test]
async fn no_journal_is_expected_while_its_first_record_is_being_written() {
    let folder = Folder::new();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let contact = key(117, 11);
    saved(&keys, &journal, 1, |model| {
        put(model, 1, contact, TrustState::Accepted);
        running(model, 1);
    })
    .await;
    let (gate, mut writing, release) = Gate::new(0);
    let mut app = run_with(&folder, &Directory::default(), &keys, &journal, gate);
    app.send(Action::PageReady);
    until(&mut app, |body| all_serving(body, 1)).await;
    app.send(Action::RotationStart {
        address_id: page_address(1),
        chosen: vec![page_contact(1)],
        grouping: Grouping::PerContact,
    });
    within(writing.recv()).await.expect("the write began");
    let model = journal.saved().await.model.expect("a model is saved");
    assert!(!model.rotations_expected);
    assert_eq!(model.addresses.len(), 1);
    drop(release);
    offered(&mut app, 1).await;
    let model = journal.saved().await.model.expect("a model is saved");
    assert!(model.rotations_expected);
    assert_eq!(model.addresses.len(), 2);
    within(app.handle.shutdown()).await;
}

/// A journal is expected; `damaged` is its file, or there is none. Contact 2 was cut.
async fn without_a_journal(case: u8, damaged: Option<&[u8]>) {
    let folder = Folder::new();
    let file = folder.0.join("rotations");
    if let Some(bytes) = damaged {
        fs::write(&file, bytes).expect("the damaged file");
    }
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let (kept, cut) = (key(case, 11), key(case, 12));
    let own = saved(&keys, &journal, 1, |model| {
        put(model, 1, kept, TrustState::Accepted);
        put(model, 2, cut, TrustState::Accepted);
        running(model, 1);
        for command in [
            state::Command::CutKey {
                address: state::AddressId::new(1),
                key: cut,
            },
            state::Command::ExpectRotations,
        ] {
            model.apply(command).expect("the command applies");
        }
    })
    .await;
    let source = PeerKey::of(&own[0]);
    let directory = Directory::default();
    let mut app = run_over(&folder, &directory, &keys, &journal);
    app.send(Action::PageReady);
    let mut seen = upto(&mut app, serving).await;
    seen.extend(app.quiet().await.into_iter().map(|event| event.body));
    assert_eq!(
        errors(&seen),
        [ErrorCode::RotationUnavailable],
        "reported once"
    );

    let allowed = raw_peer(case, 11, source).await;
    drop(served_by(&allowed, dialed(&directory, source)).await);
    let shut = raw_peer(case, 12, source).await;
    refused_by(&shut, dialed(&directory, source)).await;
    let request = app.send(Action::RotationStart {
        address_id: page_address(1),
        chosen: vec![page_contact(1)],
        grouping: Grouping::PerContact,
    });
    let events = app.quiet().await;
    let answer = events
        .iter()
        .find(|event| event.request_id.as_ref() == Some(&request));
    let body = answer.map(|event| &event.body);
    assert_eq!(
        body,
        Some(&EventBody::Error(ErrorCode::RotationUnavailable))
    );
    let model = journal.saved().await.model.expect("a model is saved");
    let held = (model.addresses.len(), model.cuts.len());
    assert_eq!(held, (1, 1), "nothing changed");

    gone(allowed).await;
    gone(shut).await;
    within(app.handle.shutdown()).await;
    assert_eq!(
        fs::read(&file).ok().as_deref(),
        damaged,
        "the file is as it was"
    );
}

#[tokio::test]
async fn a_damaged_journal_admits_nobody_who_was_cut_and_refuses_key_changes() {
    without_a_journal(115, Some(b"not a rotation journal")).await;
}

#[tokio::test]
async fn a_missing_journal_that_is_expected_is_not_taken_for_an_empty_one() {
    without_a_journal(116, None).await;
}

/// The gated start of
/// [`no_journal_is_expected_while_its_first_record_is_being_written`], with a second
/// address whose request inbox holds the key that the changing address carries: while
/// the SDK journal holds the begin and the model journal holds the save that adopts the
/// start, the acceptance of that key goes through like a manual add, without a
/// reservation and without waiting for the start.
#[tokio::test]
async fn an_acceptance_of_a_key_on_two_addresses_is_taken_during_a_gated_start() {
    use crate::runtime::RequestAction::{Accept, Read};
    let folder = Folder::new();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let shared = key(118, 11);
    let second = state::AddressId::new(2);
    let own = saved(&keys, &journal, 2, |model| {
        running(model, 1);
        running(model, 2);
        put(model, 1, shared, TrustState::Accepted);
        // The same key asks on the other address.
        model
            .apply(state::Command::ObserveRequest {
                address: second,
                key: shared,
                first: 5,
            })
            .expect("the request is seeded");
    })
    .await;
    let (gate, mut writing, release) = Gate::new(0);
    let directory = Directory::default();
    let mut app = run_with(&folder, &directory, &keys, &journal, gate);
    app.send(Action::PageReady);
    until(&mut app, |body| all_serving(body, 2)).await;
    app.send(Action::RotationStart {
        address_id: page_address(1),
        chosen: vec![page_contact(1)],
        grouping: Grouping::PerContact,
    });
    // The SDK journal holds the begin of the start.
    within(writing.recv()).await.expect("the write began");
    // The model journal holds the save that adopts the start from here on.
    journal.held.store(true, SeqCst);

    // The acceptance of that key is taken although the gate still holds the begin of
    // the start and the adoption save is not durable: like a manual add, without a
    // reservation and without waiting for the start.
    let requests = app.handle.requests();
    let sender = requests.clone();
    let accept =
        tokio::spawn(async move { sender.apply(second, Accept(shared, named("New"))).await });
    within(async {
        while !requests
            .apply(second, Read)
            .await
            .expect("the inbox answers")
            .accepting
        {
            assert!(
                !accept.is_finished(),
                "the gated start refused the acceptance"
            );
        }
    })
    .await;
    // An ordinary acceptance: its row is spent at once, the view keeps `accepting` while
    // the save is delayed, and nothing is marked uncertain.
    let view = requests
        .apply(second, Read)
        .await
        .expect("the inbox answers");
    assert!(view.accepting);
    assert!(view.rows.is_empty());
    assert!(view.may_be_accepted_on_restart.is_empty());

    // The gate lets the begin of the start through. The third address of the
    // adopted start is the witness, and it does not wait for the adoption save
    // to be durable; the offers going out do, so they are not checked here.
    drop(release);
    until(&mut app, |body| {
        matches!(body, EventBody::Addresses(view)
        if view.addresses.len() == 3)
    })
    .await;

    journal.release();
    let reply = within(accept)
        .await
        .expect("the acceptance ends")
        .expect("accepted");
    assert!(reply.may_be_accepted_on_restart.is_empty());
    assert!(reply.rows.is_empty());
    // Admitted like a manual add: the key is served on the second address.
    let target = PeerKey::of(&own[1]);
    let knock = raw_peer(118, 11, target).await;
    drop(served_by(&knock, dialed(&directory, target)).await);
    gone(knock).await;
    until(&mut app, |body| {
        matches!(body, EventBody::Contacts(found)
        if found.address_id == page_address(2)
            && found.contacts.len() == 1
            && found.contacts.iter().all(|held| held.state == ContactState::Active))
    })
    .await;
    within(app.handle.shutdown()).await;

    // Live and recovered agree: the key is the contact of the first address and, taken
    // from its request, of the second one.
    let recovered = Model::from_snapshot(journal.saved().await.model.unwrap()).unwrap();
    assert!(
        recovered
            .contacts_of(second)
            .any(|found| found.keys().current() == shared && found.trust() == TrustState::Accepted)
    );
    let ones = recovered
        .contact(ContactId::new(1))
        .expect("the changing contact");
    assert_eq!(ones.address(), state::AddressId::new(1));
    assert_eq!(ones.keys().current(), shared);
    assert_eq!(recovered.addresses().count(), 3, "the target of the start");
}

/// The setup of the last-slot test of `moves`, with room on the target instead of a full
/// one: a move begun in the SDK journal completes while the model save is held, an
/// acceptance on the same target is delayed behind its save, and the source is stopped
/// and removed in that state. The removal goes through, the conversation goes with the
/// contact, and the delayed acceptance lands like a manual add. Live and recovered agree.
#[tokio::test]
async fn a_source_removed_over_a_delayed_acceptance_keeps_the_moved_conversation() {
    use crate::core::contacts::{ContactId, ConversationId};
    use crate::core::proto::MessageId;
    use crate::runtime::RequestAction::{Accept, Read};
    let folder = Folder::new();
    let directory = Directory::default();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let incoming = key(237, 11);
    let applicant = key(237, 12);
    let address = state::AddressId::new(2);
    let own = saved(&keys, &journal, 2, |model| {
        running(model, 1);
        running(model, 2);
        put(model, 1, incoming, TrustState::Accepted);
        redirecting(model);
        // A few contacts on the target leave room instead of filling it.
        for index in 1..=3u8 {
            let id = u64::from(index) + 1;
            model
                .apply(state::Command::AddContact {
                    id: ContactId::new(id),
                    address,
                    conversation: ConversationId::new(id),
                    name: named("Existing"),
                    key: key(238, index),
                })
                .expect("the contact is added");
        }
        model
            .apply(state::Command::ObserveRequest {
                address,
                key: applicant,
                first: 23,
            })
            .expect("the request is seeded");
    })
    .await;
    journal.release();
    let (source, target) = (PeerKey::of(&own[0]), PeerKey::of(&own[1]));
    let net = SdkNet::direct(directory.clone()).with_rotations(folder.0.join("rotations"), Plain);
    let rotations = opened(&net).await;
    within(rotations.begin(plan(source, incoming, target), WINDOW))
        .await
        .expect("begun");
    within(rotations.close()).await;
    drop(net);
    let mut app = run_over(&folder, &directory, &keys, &journal);
    app.send(Action::PageReady);
    offered(&mut app, 1).await;
    let peer = raw_peer(237, 11, source).await;

    // Everything below waits behind the save of the model.
    journal.held.store(true, SeqCst);

    // The acceptance on the target is taken although the model save is held; it is
    // delayed behind that save like every other edit.
    let requests = app.handle.requests();
    let sender = requests.clone();
    let accept =
        tokio::spawn(async move { sender.apply(address, Accept(applicant, named("New"))).await });
    within(async {
        while !requests
            .apply(address, Read)
            .await
            .expect("the inbox answers")
            .accepting
        {
            assert!(!accept.is_finished(), "the acceptance was refused");
        }
    })
    .await;
    // An ordinary acceptance: its row is spent at once, the view keeps `accepting` while
    // the save is delayed, and nothing is marked uncertain.
    let view = requests
        .apply(address, Read)
        .await
        .expect("the inbox answers");
    assert!(view.accepting);
    assert!(view.rows.is_empty());
    assert!(view.may_be_accepted_on_restart.is_empty());

    // The move completes although the model save is held.
    assert_eq!(accept_move(&peer, &directory, source).await, target);
    let now = moved(&mut app, 1).await;
    assert_eq!(now[&page_contact(1)], page_address(2));

    // A conversation with content goes with the contact. The page stays quiet
    // while the journal holds the save: the message is invisible until it is
    // durable, and the wait below checks it after the release.
    let message: crate::bridge::MessageId = MessageId::from_bytes([4; 16]).into();
    app.send(Action::SendText {
        address_id: page_address(2),
        contact_id: page_contact(1),
        message_id: message.clone(),
        text: MessageText::new("kept").expect("the text is valid"),
    });

    // The source is stopped and removed while the acceptance is delayed.
    app.send(Action::AddressStop {
        address_id: page_address(1),
    });
    until(&mut app, |body| {
        matches!(body, EventBody::Addresses(view)
        if view.addresses.iter().any(|found| found.id == page_address(1)
            && found.state == AddressState::Stopped))
    })
    .await;
    app.send(Action::AddressRemove {
        address_id: page_address(1),
    });
    until(&mut app, |body| {
        matches!(body, EventBody::Addresses(view)
        if view.addresses.len() == 1
            && view.addresses[0].id == page_address(2)
            && view.addresses[0].state == AddressState::Serving)
    })
    .await;

    journal.release();
    let reply = within(accept)
        .await
        .expect("the acceptance ends")
        .expect("accepted");
    assert!(reply.may_be_accepted_on_restart.is_empty());
    assert!(reply.rows.is_empty());
    // Live agreement: the conversation went with the contact, who stays moved.
    app.send(page(&page_address(2), 1));
    until(&mut app, |body| {
        matches!(body, EventBody::Conversation(held)
        if held.address_id == page_address(2)
            && held.contact_id == page_contact(1)
            && held.messages.iter().any(|found| found.id == message))
    })
    .await;
    gone(peer).await;
    within(app.handle.shutdown()).await;

    // Recovered agreement over the same folder and journal.
    let mut app = run_over(&folder, &directory, &keys, &journal);
    app.send(Action::PageReady);
    until(&mut app, |body| all_serving(body, 1)).await;
    app.send(page(&page_address(2), 1));
    until(&mut app, |body| {
        matches!(body, EventBody::Conversation(held)
        if held.address_id == page_address(2)
            && held.contact_id == page_contact(1)
            && held.messages.iter().any(|found| found.id == message))
    })
    .await;
    within(app.handle.shutdown()).await;
    let recovered = Model::from_snapshot(journal.saved().await.model.unwrap()).unwrap();
    assert_eq!(recovered.addresses().count(), 1, "the target only");
    let ones = recovered
        .contact(ContactId::new(1))
        .expect("the moved contact");
    assert_eq!(ones.address(), address);
    assert_eq!(ones.keys().current(), incoming);
    assert!(
        recovered
            .contacts_of(address)
            .any(|found| found.keys().current() == applicant
                && found.trust() == TrustState::Accepted)
    );
}
