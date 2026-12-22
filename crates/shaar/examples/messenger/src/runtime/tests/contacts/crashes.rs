//! What a run finds after one that broke off between the steps of a key change, and without
//! a journal it can read. The store folder, the SDK's journal and the loopback network are
//! real; what the broken run did is done here by hand.

use std::fs;
use std::sync::Arc;

use shaar::identity::Identity;
use shaar::{AllowList, PeerKey};
use tokio::sync::mpsc;

use super::super::{App, TestJournal, TestKeys, key, within};
use super::moves::{
    Plain, accept_move, all_serving, boot, moved, offered, redirecting, refused_by, running,
    served_by, until,
};
use super::rotation::{
    Folder, WINDOW, dialed, errors, gone, net_over, opened, plan, raw_peer, serving, upto,
};
use super::{named, page_address, page_contact, put, saved};
use crate::bridge::{Action, ContactState, ErrorCode, EventBody, Grouping};
use crate::core::contacts::TrustState;
use crate::core::state::{self, Model};
use crate::runtime::Runtime;
use crate::runtime::data::{Journal, KeyStore, MemoryClock, MemoryPicker, Record};
use crate::runtime::net::{Directory, Host, Inbox, Net, SdkHost, SdkNet};

/// Makes a store with `addresses` wanted up, contact 1 of the first one accepted, and what
/// `shape` adds; gives the identities of the addresses.
async fn left(
    folder: &Folder,
    addresses: u64,
    contact: PeerKey,
    shape: impl FnOnce(&mut Model),
) -> Vec<Identity> {
    let store = folder.made();
    let keys = store.keys();
    let mut model = Model::empty();
    let mut identities = Vec::new();
    for id in 1..=addresses {
        let (key_label, identity) = keys.create().await.expect("the key is made");
        let command = state::Command::AddAddress {
            id: state::AddressId::new(id),
            label: named("Home"),
            key: PeerKey::of(&identity),
            key_label,
        };
        model.apply(command).expect("the address is added");
        running(&mut model, id);
        identities.push(identity);
    }
    put(&mut model, 1, contact, TrustState::Accepted);
    shape(&mut model);
    let journal = store.journal().expect("the journal opens");
    let revision = journal.append(vec![Record::Model(model.snapshot())]);
    let mut durable = journal.durable();
    within(durable.wait_for(|saved| *saved >= revision))
        .await
        .expect("the model is saved");
    within(journal.finish()).await;
    identities
}

/// A running host of an address, as the broken run had it.
async fn host(net: &SdkNet, identity: &Identity, contact: PeerKey) -> SdkHost {
    let (sender, _) = mpsc::channel(1);
    let inbox = Inbox::new(state::AddressId::new(1), sender);
    let allow = AllowList::new([contact]).expect("the list is valid");
    within(net.start(identity.clone(), allow, false, inbox))
        .await
        .expect("the host starts")
}

/// The run that found the folder, its page loaded.
fn again(folder: &Folder, directory: &Directory) -> App {
    let mut app = boot(folder, false, directory);
    app.send(Action::PageReady);
    app
}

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

#[tokio::test]
async fn a_rotation_whose_addresses_were_never_saved_is_cancelled_and_forgotten() {
    let folder = Folder::new();
    let contact = key(111, 11);
    let own = left(&folder, 1, contact, |model| {
        model
            .apply(state::Command::ExpectRotations)
            .expect("the command applies");
    })
    .await;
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
    let net = SdkNet::direct(directory.clone()).with_rotations(file.clone(), Plain);
    let handle = Runtime::start(
        net,
        Arc::clone(&keys),
        Arc::clone(&journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut app = App {
        handle,
        keys: Arc::clone(&keys),
        journal: Arc::clone(&journal),
        sent: 0,
    };
    app.send(Action::PageReady);
    let mut seen = upto(&mut app, serving).await;
    seen.extend(app.quiet().await.into_iter().map(|event| event.body));
    assert_eq!(errors(&seen), [ErrorCode::Internal], "reported once");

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
    assert_eq!(body, Some(&EventBody::Error(ErrorCode::RotationRefused)));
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
