//! A key change while addresses are paused, stopped, removed or out of places, and while the
//! contact changes its own key.

use std::sync::Arc;

use shaar::{Peer, PeerKey, RotationNotice, VerifiedRotation};

use super::super::super::{TestJournal, TestKeys, key, within};
use super::super::rotation::{Folder, WINDOW, dialed, gone, net_over, opened, plan, raw_peer};
use super::super::{page_address, page_contact, put, saved};
use super::{
    Offers, Scene, accept_move, again, done, left, moved, offer_to, offered, redirecting, refusal,
    rotation_start, run_over, running, served_by, until,
};
use crate::bridge::{
    Action, AddressId, AddressState, ErrorCode, EventBody, Grouping, RotationProgress,
};
use crate::core::contacts::{self, TrustState};
use crate::core::state::{self, RunState};
use crate::runtime::net::Directory;

/// Whether the list shows address `id` in `state`.
fn shows(body: &EventBody, id: &AddressId, state: AddressState) -> bool {
    matches!(body, EventBody::Addresses(view)
        if view.addresses.iter().any(|found| found.id == *id && found.state == state))
}

/// Whether the changes show an open offer.
fn has_offer(body: &EventBody) -> bool {
    let EventBody::Rotations(view) = body else {
        return false;
    };
    let groups = view.items.iter().flat_map(|item| &item.groups);
    let mut members = groups.flat_map(|group| &group.contacts);
    members.any(|member| member.progress == RotationProgress::Offered)
}

/// Asks until the offer is there: a call that opens the way may still run.
pub(super) async fn once_offered(
    peer: &Peer,
    directory: &Directory,
    source: PeerKey,
) -> VerifiedRotation {
    within(async {
        loop {
            let asked = peer.ask_rotation(dialed(directory, source)).await;
            if let Ok(RotationNotice::Offered(offer)) = asked {
                return offer;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
}

/// Asks until there is no offer any more.
async fn once_withdrawn(peer: &Peer, directory: &Directory, source: PeerKey) {
    within(async {
        loop {
            let asked = peer.ask_rotation(dialed(directory, source)).await;
            if matches!(asked, Ok(RotationNotice::NotOffered)) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// A store whose contact 1 is chosen for a change to the second address, begun in the
/// journal and offered to nobody; address `held` is left `wanted`.
async fn begun(folder: &Folder, contact: PeerKey, held: u64, wanted: RunState) -> [PeerKey; 2] {
    let own = left(folder, 2, contact, |model| {
        redirecting(model);
        let address = state::AddressId::new(held);
        let command = state::Command::SetWanted { address, wanted };
        model.apply(command).expect("the address is wanted");
    })
    .await;
    let keys = [PeerKey::of(&own[0]), PeerKey::of(&own[1])];
    let store = folder.reopened();
    let (net, _) = net_over(&store, &Directory::default());
    let rotations = opened(&net).await;
    let change = plan(keys[0], contact, keys[1]);
    within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.close()).await;
    keys
}

#[tokio::test]
async fn a_paused_or_stopped_target_is_offered_once_it_runs() {
    let run = Action::AddressResume {
        address_id: page_address(2),
    };
    let start = Action::AddressStart {
        address_id: page_address(2),
    };
    for (case, wanted, open) in [
        (131, RunState::Paused, run),
        (132, RunState::Stopped, start),
    ] {
        let folder = Folder::new();
        let contact = key(case, 11);
        let [source, target] = begun(&folder, contact, 2, wanted).await;
        let directory = Directory::default();
        let mut app = again(&folder, &directory);
        // Its host has to be there before it can be resumed.
        let held = match wanted {
            RunState::Paused => AddressState::Paused,
            _ => AddressState::Stopped,
        };
        until(&mut app, |body| {
            shows(body, &page_address(1), AddressState::Serving)
                && shows(body, &page_address(2), held)
        })
        .await;
        let peer = raw_peer(case, 11, source).await;
        let asked = within(peer.ask_rotation(dialed(&directory, source))).await;
        assert!(matches!(asked, Ok(RotationNotice::NotOffered)));
        app.send(open);
        offered(&mut app, 1).await;
        assert_eq!(accept_move(&peer, &directory, source).await, target);
        moved(&mut app, 1).await;
        gone(peer).await;
        within(app.handle.shutdown()).await;
    }
}

#[tokio::test]
async fn a_paused_or_stopped_source_keeps_its_offers() {
    let folder = Folder::new();
    let contact = key(133, 11);
    let [source, target] = begun(&folder, contact, 1, RunState::Paused).await;
    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    let home = page_address(1);
    // The offer is recorded and the paused host is there, in either order.
    let (mut paused, mut open) = (false, false);
    until(&mut app, |body| {
        paused |= shows(body, &home, AddressState::Paused);
        open |= has_offer(body);
        paused && open
    })
    .await;
    let peer = raw_peer(133, 11, source).await;
    let asked = within(peer.ask_rotation(dialed(&directory, source))).await;
    assert!(asked.is_err(), "a paused address takes no question");
    let resume = Action::AddressResume {
        address_id: home.clone(),
    };
    done(&mut app, resume).await;
    once_offered(&peer, &directory, source).await;

    let stop = Action::AddressStop {
        address_id: home.clone(),
    };
    app.send(stop);
    until(&mut app, |body| shows(body, &home, AddressState::Stopped)).await;
    let start = Action::AddressStart {
        address_id: home.clone(),
    };
    app.send(start);
    until(&mut app, |body| shows(body, &home, AddressState::Serving)).await;
    assert_eq!(offer_to(&peer, &directory, source).await, target);
    assert_eq!(accept_move(&peer, &directory, source).await, target);
    moved(&mut app, 1).await;
    gone(peer).await;
    within(app.handle.shutdown()).await;
}

/// Stops address `id` and removes it.
async fn removed(scene: &mut Scene, id: &AddressId) {
    scene.app.send(Action::AddressStop {
        address_id: id.clone(),
    });
    until(&mut scene.app, |body| {
        shows(body, id, AddressState::Stopped)
    })
    .await;
    let remove = Action::AddressRemove {
        address_id: id.clone(),
    };
    done(&mut scene.app, remove).await;
}

#[tokio::test]
async fn a_removed_target_withdraws_what_was_not_accepted() {
    let mut scene = Scene::new(134).await;
    scene
        .app
        .send(rotation_start(&[1, 2], Grouping::PerContact));
    let Offers { targets, .. } = offered(&mut scene.app, 2).await;
    accept_move(scene.peer(2), &scene.directory, scene.source).await;
    moved(&mut scene.app, 1).await;
    removed(&mut scene, &targets[&page_contact(1)]).await;
    once_withdrawn(scene.peer(1), &scene.directory, scene.source).await;
    let old = dialed(&scene.directory, scene.source);
    drop(served_by(scene.peer(1), old).await);
    scene.end().await;
}

#[tokio::test]
async fn a_removed_source_takes_its_changes_and_leaves_who_moved() {
    let mut scene = Scene::new(135).await;
    let keys = scene.change(&[2], Grouping::OneNewKey).await;
    removed(&mut scene, &page_address(1)).await;
    until(
        &mut scene.app,
        |body| matches!(body, EventBody::Rotations(view) if view.items.is_empty()),
    )
    .await;
    drop(served_by(scene.peer(2), dialed(&scene.directory, keys[&2].0)).await);
    scene.end().await;
}

/// The contact took a new key of its own while it was offered a move: it is offered the
/// same target under the new one.
#[tokio::test]
async fn a_contact_that_changed_its_key_meanwhile_is_offered_again() {
    let folder = Folder::new();
    let (old, new) = (key(136, 11), key(136, 12));
    let own = left(&folder, 2, old, |model| {
        let contact = contacts::ContactId::new(1);
        for command in [
            state::Command::AddKey { contact, key: new },
            state::Command::SetCurrentKey { contact, key: new },
        ] {
            model.apply(command).expect("the command applies");
        }
        redirecting(model);
    })
    .await;
    let (source, target) = (PeerKey::of(&own[0]), PeerKey::of(&own[1]));
    let store = folder.reopened();
    let (net, _) = net_over(&store, &Directory::default());
    let rotations = opened(&net).await;
    let change = plan(source, old, target);
    within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.close()).await;
    drop((net, store));

    let directory = Directory::default();
    let mut app = again(&folder, &directory);
    let peer = raw_peer(136, 12, source).await;
    until(&mut app, |body| {
        shows(body, &page_address(1), AddressState::Serving)
    })
    .await;
    let offer = once_offered(&peer, &directory, source).await;
    assert_eq!(offer.target(), target);
    let (from, to) = (dialed(&directory, source), dialed(&directory, target));
    within(peer.accept_rotation(&offer, from, to))
        .await
        .expect("accepted");
    moved(&mut app, 1).await;
    gone(peer).await;
    within(app.handle.shutdown()).await;
}

/// The places that a change is about to take are not given to another start.
#[tokio::test]
async fn a_start_of_an_address_does_not_take_a_place_that_a_change_keeps() {
    let folder = Folder::new();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    saved(&keys, &journal, 2, |model| {
        for index in 1..=7 {
            put(model, index, key(130, index as u8), TrustState::Accepted);
        }
        running(model, 1);
    })
    .await;
    let mut app = run_over(&folder, &Directory::default(), &keys, &journal);
    app.send(Action::PageReady);
    until(&mut app, |body| {
        shows(body, &page_address(1), AddressState::Serving)
    })
    .await;
    // No key is made until the other start has been answered.
    keys.open.send_replace(false);
    let chosen: Vec<u64> = (1..=7).collect();
    app.send(rotation_start(&chosen, Grouping::PerContact));
    let other = Action::AddressStart {
        address_id: page_address(2),
    };
    let refused = refusal(&mut app, other).await;
    assert_eq!(refused, ErrorCode::LimitExceeded);
    keys.open.send_replace(true);
    offered(&mut app, 7).await;
    within(app.handle.shutdown()).await;
}
