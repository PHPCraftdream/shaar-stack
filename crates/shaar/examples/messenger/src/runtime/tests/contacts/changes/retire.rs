//! What ends part of a key change: a withdrawn offer, a contact cut from the old address by
//! the user, a block or a removal, and one let back.

use std::collections::HashMap;
use std::sync::Arc;

use shaar::{PeerKey, RotationNotice};

use super::super::super::{Node, TestJournal, TestKeys, key, start, within};
use super::super::rotation::{Folder, WINDOW, dialed, gone, net_over, opened, plan, raw_peer};
use super::super::{accept, add, block, named, page_address, page_contact, put, remove};
use super::{
    Offers, Plain, Scene, accept_move, again, all_serving, done, host, left, moved, offer_to,
    offered, redirecting, refusal, refused_by, rotation_start, served_by, until,
};
use crate::bridge::{
    Action, Command, ContactId, ErrorCode, EventBody, Grouping, MessageText, RequestId, RotationId,
    RotationProgress, encode_command,
};
use crate::core::contacts::{self, KeyLabel, TrustState};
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
/// gives the change, the offer of the first and the new key of the second.
async fn half_moved(scene: &mut Scene) -> (RotationId, PeerKey, PeerKey) {
    scene
        .app
        .send(rotation_start(&[1, 2], Grouping::PerContact));
    let Offers { id, .. } = offered(&mut scene.app, 2).await;
    let first = offer_to(scene.peer(1), &scene.directory, scene.source).await;
    let second = accept_move(scene.peer(2), &scene.directory, scene.source).await;
    moved(&mut scene.app, 1).await;
    (id, first, second)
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
async fn retired_contacts_get_nothing_from_the_old_address_until_let_back() {
    let mut scene = Scene::new(120).await;
    let (id, _, second) = half_moved(&mut scene).await;
    // One was only offered, one has moved.
    done(&mut scene.app, retire(&id, 1)).await;
    let view = done(&mut scene.app, retire(&id, 2)).await;
    let cut = pair(RotationProgress::Cut, RotationProgress::MovedCut);
    assert_eq!(standing(&view), cut);
    retired(&scene, second).await;

    let mut scene = scene.restart().await;
    until(&mut scene.app, |body| all_serving(body, 3)).await;
    retired(&scene, second).await;

    done(&mut scene.app, let_back(1)).await;
    let view = done(&mut scene.app, let_back(2)).await;
    let back = pair(RotationProgress::Cancelled, RotationProgress::Moved);
    assert_eq!(standing(&view), back);
    // At once, and again after a restart, whose attach leaves the cut keys out.
    for restart in [false, true] {
        if restart {
            scene = scene.restart().await;
            until(&mut scene.app, |body| all_serving(body, 3)).await;
        }
        let old = dialed(&scene.directory, scene.source);
        let peer = scene.peer(1);
        within(peer.forget(scene.source)).await.expect("forgotten");
        drop(served_by(peer, old).await);
        // The one that had moved is heard again; its sessions stay on its new address.
        within(scene.peer(2).ask_rotation(old))
            .await
            .expect("answered");
    }
    scene.end().await;
}

#[tokio::test]
async fn a_cancel_leaves_the_contact_on_the_old_address_and_a_moved_one_moved() {
    let mut scene = Scene::new(121).await;
    let (id, _, second) = half_moved(&mut scene).await;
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
    let (_, first, second) = half_moved(&mut scene).await;
    done(&mut scene.app, block(1, 1)).await;
    // The second one is named by the address it has left.
    done(&mut scene.app, block(1, 2)).await;
    let blocked = [(1, first), (2, second)];
    shut(&scene, blocked).await;

    let mut scene = scene.restart().await;
    until(&mut scene.app, |body| all_serving(body, 3)).await;
    shut(&scene, blocked).await;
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
    let folder = Folder::new();
    let directory = Directory::default();
    let file = folder.0.join("rotations");
    let net = SdkNet::direct(directory.clone()).with_rotations(file, Plain);
    let rotations = opened(&net).await;
    let contact = key(125, 11);
    let source = start(&net, 125, 1, &[contact]).await;
    let target = start(&net, 125, 2, &[contact]).await;
    let peer = raw_peer(125, 11, source.key).await;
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

    // Neither call runs before the block is applied; the advance reads the journal first.
    bench.advance(id);
    let command = Command {
        request_id: RequestId::new("r1").expect("the id is valid"),
        action: block(1, 1),
    };
    bench.send(&encode_command(&command).expect("the command is valid"));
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
