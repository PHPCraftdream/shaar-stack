//! What ends part of a key change: a withdrawn offer, a contact cut from the old address by
//! the user, a block or a removal, and one let back.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::{JournalSeal, Peer, PeerKey, RotationNotice};

use super::super::super::{App, Node, TestJournal, TestKeys, key, start, within};
use super::super::rotation::{Folder, WINDOW, dialed, gone, net_over, opened, plan, raw_peer};
use super::super::{accept, add, block, named, page_address, page_contact, put, remove, saved};
use super::presence::once_offered;
use super::{
    Gate, Offers, Plain, Scene, accept_move, again, all_serving, answer_of, answer_to, done, host,
    left, moved, offer_to, offered, redirecting, refusal, refused_by, rotation_start, run_with,
    running, served_by, until,
};
use crate::bridge::{
    Action, Command, ContactId, ContactState, ErrorCode, EventBody, Grouping, MessageText,
    RequestId, RotationId, RotationProgress, decode_event, encode_command,
};
use crate::core::contacts::{self, ConversationId, KeyLabel, TrustState};
use crate::core::proto::MessageId;
use crate::core::state::{self, Model};
use crate::runtime::data::{Journal as _, Record};
use crate::runtime::net::{Directory, Host, SdkNet};
use crate::runtime::owner::probe::Bench;

fn retire(id: &RotationId, contact: u64) -> Action {
    Action::RotationRetire {
        rotation_id: id.clone(),
        contact_id: page_contact(contact),
    }
}

fn let_back(contact: u64) -> Action {
    Action::RotationLetBack {
        address_id: page_address(1),
        contact_id: page_contact(contact),
    }
}

fn cancel(id: &RotationId, contacts: &[u64]) -> Action {
    Action::RotationCancel {
        rotation_id: id.clone(),
        contact_ids: contacts.iter().copied().map(page_contact).collect(),
    }
}

/// Where each contact of the changes stands.
fn standing(body: &EventBody) -> HashMap<ContactId, RotationProgress> {
    let EventBody::Rotations(view) = body else {
        panic!("not the key changes: {body:?}");
    };
    let groups = view.items.iter().flat_map(|item| &item.groups);
    groups
        .flat_map(|group| &group.contacts)
        .map(|member| (member.contact_id.clone(), member.progress))
        .collect()
}

fn pair(first: RotationProgress, second: RotationProgress) -> HashMap<ContactId, RotationProgress> {
    HashMap::from([(page_contact(1), first), (page_contact(2), second)])
}

/// A change of contacts 1 and 2 to keys of their own, which the second one has accepted;
/// gives the change with its new addresses, the offer of the first and the new key of the
/// second.
async fn half_moved(scene: &mut Scene) -> (Offers, PeerKey, PeerKey) {
    scene
        .app
        .send(rotation_start(&[1, 2], Grouping::PerContact));
    let offers = offered(&mut scene.app, 2).await;
    let first = offer_to(scene.peer(1), &scene.directory, scene.source).await;
    let second = accept_move(scene.peer(2), &scene.directory, scene.source).await;
    moved(&mut scene.app, 1).await;
    (offers, first, second)
}

/// The contact that the refusal of a change names.
async fn kept_out(app: &mut App, action: Action) -> ContactId {
    match answer_of(app, action).await {
        EventBody::ContactError {
            code: ErrorCode::ContactKeptOut,
            contact_id,
        } => contact_id,
        other => panic!("nobody is kept out: {other:?}"),
    }
}

/// Asks for a preview until the journal has freed the contact: that is a call of its own.
async fn freed(app: &mut App, preview: Action) {
    within(async {
        loop {
            match answer_of(app, preview.clone()).await {
                EventBody::RotationPreview(_) => return,
                EventBody::ContactError {
                    code: ErrorCode::ContactKeptOut,
                    ..
                } => tokio::task::yield_now().await,
                other => panic!("no preview: {other:?}"),
            }
        }
    })
    .await;
}

/// A preview of a change of contact 1 alone.
fn preview_first() -> Action {
    Action::RotationPreview {
        address_id: page_address(1),
        chosen: vec![page_contact(1)],
        grouping: Grouping::PerContact,
    }
}

fn has_no_change(body: &EventBody) -> bool {
    matches!(body, EventBody::Rotations(view) if view.items.is_empty())
}

/// Neither retired contact gets anything from the old address; the moved one still works on
/// its new one, and the others are not touched.
async fn retired(scene: &Scene, second: PeerKey) {
    let old = dialed(&scene.directory, scene.source);
    for contact in [1, 2] {
        refused_by(scene.peer(contact), old).await;
        assert!(within(scene.peer(contact).ask_rotation(old)).await.is_err());
    }
    drop(served_by(scene.peer(2), dialed(&scene.directory, second)).await);
    drop(served_by(scene.peer(3), old).await);
}

#[tokio::test]
async fn retired_contacts_get_nothing_from_the_old_address_and_one_not_moved_is_let_back() {
    let mut scene = Scene::new(120).await;
    let (Offers { id, .. }, _, second) = half_moved(&mut scene).await;
    // One was only offered, one has moved.
    done(&mut scene.app, retire(&id, 1)).await;
    let view = done(&mut scene.app, retire(&id, 2)).await;
    let cut = pair(RotationProgress::Cut, RotationProgress::MovedCut);
    assert_eq!(standing(&view), cut);
    retired(&scene, second).await;

    let mut scene = scene.restart().await;
    until(&mut scene.app, |body| all_serving(body, 3)).await;
    retired(&scene, second).await;

    let view = done(&mut scene.app, let_back(1)).await;
    let back = pair(RotationProgress::Cancelled, RotationProgress::MovedCut);
    assert_eq!(standing(&view), back);
    let code = refusal(&mut scene.app, let_back(2)).await;
    assert_eq!(code, ErrorCode::ContactHasMoved);
    // At once, and again after a restart, whose attach leaves the cut keys out.
    for restart in [false, true] {
        if restart {
            scene = scene.restart().await;
            until(&mut scene.app, |body| all_serving(body, 3)).await;
        }
        let old = dialed(&scene.directory, scene.source);
        for contact in [1, 2] {
            let peer = scene.peer(contact);
            within(peer.forget(scene.source)).await.expect("forgotten");
        }
        drop(served_by(scene.peer(1), old).await);
        refused_by(scene.peer(2), old).await;
        assert!(within(scene.peer(2).ask_rotation(old)).await.is_err());
    }
    // The journal has lifted the cut of the first one, beside the move that it keeps.
    freed(&mut scene.app, preview_first()).await;
    scene.app.send(rotation_start(&[1], Grouping::PerContact));
    offered(&mut scene.app, 1).await;
    accept_move(scene.peer(1), &scene.directory, scene.source).await;
    moved(&mut scene.app, 1).await;
    scene.end().await;
}

#[tokio::test]
async fn a_contact_let_back_takes_part_in_a_later_change() {
    let mut scene = Scene::new(126).await;
    scene.app.send(rotation_start(&[1], Grouping::OneNewKey));
    let Offers { id, .. } = offered(&mut scene.app, 1).await;
    done(&mut scene.app, retire(&id, 1)).await;
    let view = done(&mut scene.app, let_back(1)).await;
    // Nothing else is worth remembering of that change.
    if !has_no_change(&view) {
        until(&mut scene.app, has_no_change).await;
    }
    scene.app.send(rotation_start(&[1], Grouping::OneNewKey));
    offered(&mut scene.app, 1).await;
    accept_move(scene.peer(1), &scene.directory, scene.source).await;
    moved(&mut scene.app, 1).await;
    scene.end().await;
}

/// A runtime with one address and its accepted contact 1, a raw `Peer`, offered a move.
struct One {
    folder: Folder,
    directory: Directory,
    journal: Arc<TestJournal>,
    app: App,
    change: RotationId,
    source: PeerKey,
    peer: Peer,
}

impl One {
    async fn offered(case: u8, seal: impl JournalSeal) -> Self {
        Self::offered_to(case, seal, 1).await
    }

    /// [`One::offered`] with the accepted contacts 1 to `count`, all offered one move; the
    /// peer is contact 1.
    async fn offered_to(case: u8, seal: impl JournalSeal, count: u8) -> Self {
        let folder = Folder::new();
        let directory = Directory::default();
        let keys = Arc::<TestKeys>::default();
        let journal = Arc::<TestJournal>::default();
        let own = saved(&keys, &journal, 1, |model| {
            for index in 1..=count {
                let contact = key(case, 10 + index);
                put(model, u64::from(index), contact, TrustState::Accepted);
            }
            running(model, 1);
        })
        .await;
        let mut app = run_with(&folder, &directory, &keys, &journal, seal);
        app.send(Action::PageReady);
        until(&mut app, |body| all_serving(body, 1)).await;
        let chosen: Vec<u64> = (1..=u64::from(count)).collect();
        app.send(rotation_start(&chosen, Grouping::OneNewKey));
        let Offers { id, .. } = offered(&mut app, chosen.len()).await;
        let source = PeerKey::of(&own[0]);
        let peer = raw_peer(case, 11, source).await;
        Self {
            folder,
            directory,
            journal,
            app,
            change: id,
            source,
            peer,
        }
    }

    async fn end(self) {
        gone(self.peer).await;
        within(self.app.handle.shutdown()).await;
        drop(self.folder);
    }
}

/// The answers of two commands, in whichever order they come.
async fn both(app: &mut App, first: RequestId, second: RequestId) -> (EventBody, EventBody) {
    let (mut one, mut two) = (None, None);
    within(async {
        while one.is_none() || two.is_none() {
            let text = app.handle.recv().await.expect("the runtime is up");
            let event = decode_event(&text).expect("a bridge event");
            if event.request_id.as_ref() == Some(&first) {
                one = Some(event.body);
            } else if event.request_id.as_ref() == Some(&second) {
                two = Some(event.body);
            }
        }
    })
    .await;
    one.zip(two).expect("both were waited for")
}

/// Whether the changes show contact 1 as `progress`.
fn first_is(body: &EventBody, progress: RotationProgress) -> bool {
    matches!(body, EventBody::Rotations(_))
        && standing(body).get(&page_contact(1)) == Some(&progress)
}

#[tokio::test]
async fn a_contact_let_back_before_the_journal_is_asked_keeps_its_offer() {
    let mut one = One::offered(127, Plain).await;
    one.journal.held.store(true, SeqCst);
    let cut = one.app.send(retire(&one.change, 1));
    until(&mut one.app, |body| first_is(body, RotationProgress::Cut)).await;
    let back = one.app.send(let_back(1));
    until(&mut one.app, |body| {
        first_is(body, RotationProgress::Offered)
    })
    .await;
    // Both are saved now: the cut was lifted before it could be asked.
    one.journal.release();
    let (view, _) = both(&mut one.app, cut, back).await;
    assert!(first_is(&view, RotationProgress::Offered), "{view:?}");
    let old = dialed(&one.directory, one.source);
    drop(served_by(&one.peer, old).await);
    // The offer is put back by a call of its own.
    once_offered(&one.peer, &one.directory, one.source).await;
    one.end().await;
}

#[tokio::test]
async fn a_retire_and_a_let_back_each_push_the_contact_as_it_is_now() {
    fn pushed(body: &EventBody, retired: bool) -> bool {
        matches!(body, EventBody::Contacts(view)
            if view.contacts.iter().any(|found| (found.state == ContactState::Retired) == retired))
    }
    let mut one = One::offered(152, Plain).await;
    one.app.send(retire(&one.change, 1));
    until(&mut one.app, |body| pushed(body, true)).await;
    one.app.send(let_back(1));
    until(&mut one.app, |body| pushed(body, false)).await;
    one.end().await;
}

/// Contact 2 has moved, so the rotation is kept and the cut of contact 1 is lifted in it.
#[tokio::test]
async fn a_contact_let_back_is_kept_out_until_the_journal_has_freed_it() {
    let mut one = One::offered_to(138, Plain, 3).await;
    let other = raw_peer(138, 12, one.source).await;
    accept_move(&other, &one.directory, one.source).await;
    moved(&mut one.app, 1).await;
    done(&mut one.app, retire(&one.change, 1)).await;
    // The let back is not saved yet, so the journal is not asked.
    one.journal.held.store(true, SeqCst);
    let back = one.app.send(let_back(1));
    // A later call of the journal: a lift that had been asked would be in the view by now.
    done(&mut one.app, cancel(&one.change, &[3])).await;
    let start = rotation_start(&[1], Grouping::PerContact);
    for action in [preview_first(), start.clone()] {
        assert_eq!(kept_out(&mut one.app, action).await, page_contact(1));
    }
    one.journal.release();
    answer_to(&mut one.app, back).await;
    freed(&mut one.app, preview_first()).await;
    // Retired again, the journal records no cut: the model's mark alone keeps it out.
    done(&mut one.app, retire(&one.change, 1)).await;
    for action in [preview_first(), start] {
        assert_eq!(kept_out(&mut one.app, action).await, page_contact(1));
    }
    gone(other).await;
    one.end().await;
}

/// The attach of a start leaves a cut key out. A lift that lands before the owner takes the
/// host over must not keep the contact out of it.
#[tokio::test]
async fn a_host_started_during_a_lift_still_admits_the_contact() {
    let folder = Folder::new();
    let directory = Directory::default();
    let net = SdkNet::direct(directory.clone()).with_rotations(folder.0.join("rotations"), Plain);
    let rotations = opened(&net).await;
    let contact = key(139, 11);
    let first = start(&net, 139, 1, &[contact]).await;
    let target = start(&net, 139, 2, &[contact]).await;
    let source = first.key;
    let change = plan(source, contact, target.key);
    let id = within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.advance(id)).await.expect("advanced");
    within(rotations.cut(id, contact)).await.expect("cut");
    within(first.host.join()).await.expect("the host joins");

    // The start attaches while the cut is recorded; the lift lands after it.
    let second = start(&net, 139, 1, &[contact]).await;
    let peer = raw_peer(139, 11, source).await;
    refused_by(&peer, dialed(&directory, source)).await;
    within(rotations.lift_cut(id, contact))
        .await
        .expect("lifted");

    let mut model = Model::empty();
    let command = state::Command::AddAddress {
        id: state::AddressId::new(1),
        label: named("Home"),
        key: source,
        key_label: KeyLabel::new("key-1").expect("the label is valid"),
    };
    model.apply(command).expect("the address is added");
    put(&mut model, 1, contact, TrustState::Accepted);
    let journal = Arc::<TestJournal>::default();
    journal.memory.append(vec![Record::Model(model.snapshot())]);
    let mut bench = Bench::load(net.clone(), Arc::<TestKeys>::default(), journal).await;
    // Its view is read after the lift, so it shows no cut.
    bench.rotations(rotations.clone());
    bench.arrive(state::AddressId::new(1), second.host, &[contact]);
    within(bench.finish()).await;
    within(peer.forget(source)).await.expect("forgotten");
    let admitted = within(peer.connect(dialed(&directory, source))).await;
    drop(admitted.expect("admitted"));

    drop(bench);
    gone(peer).await;
    within(target.host.join()).await.expect("the host joins");
    within(rotations.close()).await;
}

#[tokio::test]
async fn a_cut_that_reaches_the_journal_after_a_let_back_is_given_back() {
    // The begin and the offer are written; the cut is held.
    let (gate, mut writing, release) = Gate::new(2);
    let mut one = One::offered(129, gate).await;
    let cut = one.app.send(retire(&one.change, 1));
    within(writing.recv()).await.expect("the write began");
    done(&mut one.app, let_back(1)).await;
    let old = dialed(&one.directory, one.source);
    drop(served_by(&one.peer, old).await);
    // Now the journal takes the key from the running address.
    drop(release);
    answer_to(&mut one.app, cut).await;
    within(one.peer.forget(one.source))
        .await
        .expect("forgotten");
    drop(served_by(&one.peer, old).await);
    one.end().await;
}

/// Contact 1 moved to the second address; contact 2 of the third one holds the same key.
#[tokio::test]
async fn a_block_of_another_contact_with_the_same_key_leaves_the_moved_one_its_old_address() {
    let folder = Folder::new();
    let contact = key(137, 11);
    let own = left(&folder, 3, contact, |model| {
        let other = contacts::ContactId::new(2);
        for command in [
            state::Command::AddContact {
                id: other,
                address: state::AddressId::new(3),
                conversation: ConversationId::new(2),
                name: named("Eve"),
                key: contact,
            },
            state::Command::SetTrust {
                contact: other,
                trust: TrustState::Accepted,
            },
        ] {
            model.apply(command).expect("the command applies");
        }
        redirecting(model);
    })
    .await;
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
    let peer = raw_peer(137, 11, source).await;
    accept_move(&peer, &directory, source).await;
    gone(peer).await;
    within(old.join()).await.expect("the host joins");
    within(new.join()).await.expect("the host joins");
    within(rotations.close()).await;
    drop((net, store));

    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    until(&mut app, |body| all_serving(body, 3)).await;
    done(&mut app, block(3, 2)).await;
    // The moved one is still told where it went.
    let peer = raw_peer(137, 11, source).await;
    assert_eq!(offer_to(&peer, &directory, source).await, target);
    gone(peer).await;
    within(app.handle.shutdown()).await;
}

#[tokio::test]
async fn a_cancel_leaves_the_contact_on_the_old_address_and_a_moved_one_moved() {
    let mut scene = Scene::new(121).await;
    let (Offers { id, .. }, _, second) = half_moved(&mut scene).await;
    let view = done(&mut scene.app, cancel(&id, &[1, 2])).await;
    let kept = pair(RotationProgress::Cancelled, RotationProgress::Moved);
    assert_eq!(standing(&view), kept);
    let old = dialed(&scene.directory, scene.source);
    let notice = within(scene.peer(1).ask_rotation(old))
        .await
        .expect("asked");
    assert!(matches!(notice, RotationNotice::NotOffered));
    drop(served_by(scene.peer(1), old).await);
    refused_by(scene.peer(2), old).await;
    drop(served_by(scene.peer(2), dialed(&scene.directory, second)).await);
    scene.end().await;
}

/// Neither blocked contact gets a session from any address.
async fn shut(scene: &Scene, blocked: [(u64, PeerKey); 2]) {
    let old = dialed(&scene.directory, scene.source);
    for (contact, new) in blocked {
        refused_by(scene.peer(contact), old).await;
        refused_by(scene.peer(contact), dialed(&scene.directory, new)).await;
    }
    drop(served_by(scene.peer(3), old).await);
}

#[tokio::test]
async fn a_block_during_a_change_shuts_the_contact_out_everywhere() {
    let mut scene = Scene::new(122).await;
    let (Offers { targets, .. }, first, second) = half_moved(&mut scene).await;
    done(&mut scene.app, block(1, 1)).await;
    // The second one is named by the address it has left.
    done(&mut scene.app, block(1, 2)).await;
    let blocked = [(1, first), (2, second)];
    shut(&scene, blocked).await;

    let mut scene = scene.restart().await;
    until(&mut scene.app, |body| all_serving(body, 3)).await;
    shut(&scene, blocked).await;

    // Unblocked, the moved one has its new address again and not the one it left.
    let at = targets[&page_contact(2)].clone();
    let number = at.as_str().parse().expect("a number");
    done(&mut scene.app, accept(number, 2)).await;
    // A text is answered once it is saved, and so is the accept before it by then.
    let text = Action::SendText {
        address_id: at,
        contact_id: page_contact(2),
        message_id: MessageId::from_bytes([5; 16]).into(),
        text: MessageText::new("saved").expect("the text is valid"),
    };
    done(&mut scene.app, text).await;
    let peer = scene.peer(2);
    within(peer.forget(second)).await.expect("forgotten");
    drop(served_by(peer, dialed(&scene.directory, second)).await);
    let old = dialed(&scene.directory, scene.source);
    assert!(within(peer.ask_rotation(old)).await.is_err());
    scene.end().await;
}

#[tokio::test]
async fn a_removed_contact_that_moved_is_added_where_it_went_and_not_where_it_was() {
    let mut scene = Scene::new(123).await;
    let keys = scene.change(&[1], Grouping::OneNewKey).await;
    let (new, at) = keys[&1].clone();
    // Named by the address it has left.
    done(&mut scene.app, remove(1, 1)).await;
    let contact = key(123, 11);
    let code = refusal(&mut scene.app, add(1, contact, "Bob")).await;
    assert_eq!(code, ErrorCode::ContactMovedAway);
    refused_by(scene.peer(1), dialed(&scene.directory, scene.source)).await;
    refused_by(scene.peer(1), dialed(&scene.directory, new)).await;
    let target = at.as_str().parse().expect("a number");
    done(&mut scene.app, add(target, contact, "Bob")).await;
    scene.end().await;
}

#[tokio::test]
async fn an_acceptance_that_overtook_a_block_is_cut_and_the_move_waits_for_the_unblock() {
    let folder = Folder::new();
    let contact = key(124, 11);
    let own = left(&folder, 2, contact, |model| {
        let blocked = state::Command::SetTrust {
            contact: contacts::ContactId::new(1),
            trust: TrustState::Blocked,
        };
        for command in [blocked, state::Command::ExpectRotations] {
            model.apply(command).expect("the command applies");
        }
    })
    .await;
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
    let peer = raw_peer(124, 11, source).await;
    accept_move(&peer, &directory, source).await;
    gone(peer).await;
    within(old.join()).await.expect("the host joins");
    within(new.join()).await.expect("the host joins");
    within(rotations.close()).await;
    drop((net, store));

    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    until(&mut app, |body| all_serving(body, 2)).await;
    let peer = raw_peer(124, 11, source).await;
    refused_by(&peer, dialed(&directory, source)).await;
    refused_by(&peer, dialed(&directory, target)).await;

    done(&mut app, accept(1, 1)).await;
    let moved = moved(&mut app, 1).await;
    assert_eq!(moved[&page_contact(1)], page_address(2));
    // A text is answered once it is saved, and so is the accept before it by then.
    let text = Action::SendText {
        address_id: page_address(2),
        contact_id: page_contact(1),
        message_id: MessageId::from_bytes([4; 16]).into(),
        text: MessageText::new("saved").expect("the text is valid"),
    };
    done(&mut app, text).await;
    within(peer.forget(target)).await.expect("forgotten");
    drop(served_by(&peer, dialed(&directory, target)).await);
    within(peer.forget(source)).await.expect("forgotten");
    refused_by(&peer, dialed(&directory, source)).await;
    gone(peer).await;
    within(app.handle.shutdown()).await;
}

/// The journal admits a contact on a target during an advance. One blocked before that, in
/// a rotation forgotten before the advance's answer is read, is taken off again.
#[tokio::test]
async fn an_advance_that_ends_after_a_block_takes_back_what_it_admitted() {
    block_beside_an_advance(141, false).await;
}

/// An advance started while the journal does not have a block yet would admit the contact.
#[tokio::test]
async fn no_advance_starts_while_a_block_is_not_in_the_journal() {
    block_beside_an_advance(142, true).await;
}

/// A block applied after the start of an advance, or `block_first` before it.
/// `case` names its keys, which the process gives to one host at a time.
async fn block_beside_an_advance(case: u8, block_first: bool) {
    let folder = Folder::new();
    let directory = Directory::default();
    let file = folder.0.join("rotations");
    let net = SdkNet::direct(directory.clone()).with_rotations(file, Plain);
    let rotations = opened(&net).await;
    let contact = key(case, 11);
    let source = start(&net, case, 1, &[contact]).await;
    let target = start(&net, case, 2, &[contact]).await;
    let peer = raw_peer(case, 11, source.key).await;
    let change = plan(source.key, contact, target.key);
    let id = within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");

    let mut model = Model::empty();
    for (number, held) in [(1, source.key), (2, target.key)] {
        let command = state::Command::AddAddress {
            id: state::AddressId::new(number),
            label: named("Home"),
            key: held,
            key_label: KeyLabel::new(&format!("key-{number}")).expect("the label is valid"),
        };
        model.apply(command).expect("the address is added");
    }
    put(&mut model, 1, contact, TrustState::Accepted);
    redirecting(&mut model);
    let journal = Arc::<TestJournal>::default();
    journal.memory.append(vec![Record::Model(model.snapshot())]);
    let mut bench = Bench::load(net.clone(), Arc::<TestKeys>::default(), journal).await;
    bench.rotations(rotations.clone());
    let at = target.key;
    let Node { host: old, .. } = source;
    let Node { host: new, .. } = target;
    bench.arrive(state::AddressId::new(1), old, &[contact]);
    bench.arrive(state::AddressId::new(2), new, &[contact]);

    // Neither call runs before both are asked for; an advance reads the journal first.
    if !block_first {
        bench.advance(id);
    }
    let command = Command {
        request_id: RequestId::new("r1").expect("the id is valid"),
        action: block(1, 1),
    };
    bench.send(&encode_command(&command).expect("the command is valid"));
    if block_first {
        bench.advance(id);
    }
    assert_eq!(bench.advancing(id), !block_first);
    let mut changes = rotations.changes();
    within(async {
        while !rotations.view().is_empty() {
            assert!(changes.changed().await, "the journal runs");
        }
    })
    .await;
    within(bench.finish()).await;
    refused_by(&peer, dialed(&directory, at)).await;

    drop(bench);
    gone(peer).await;
    within(rotations.close()).await;
}
