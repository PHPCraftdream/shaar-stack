//! A key change of the running program: who moves where, what goes with them, and what a
//! shutdown in the middle leaves.

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};

use shaar::{JournalSeal, PeerKey};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use super::super::super::{App, Node, TestJournal, TestKeys, identity, key, lock, start, within};
use super::super::rotation::{Folder, WINDOW, dialed, free, gone, opened, plan, raw_peer};
use super::super::{decoded, named, page_address, page_contact, put, saved};
use super::{
    Plain, Scene, accept_move, all_serving, page, redirecting, rotation_start, run_over, running,
    served_by, until,
};
use crate::bridge::{
    self, Action, Command, ErrorCode, EventBody, Grouping, MessageState, RequestId,
    RotationProgress, encode_command,
};
use crate::core::DisplayName;
use crate::core::contacts::{KeyLabel, TrustState};
use crate::core::proto::{self, Conversation, ConversationEvent, DriverCommand, drive};
use crate::core::state::{self, Model};
use crate::runtime::Runtime;
use crate::runtime::data::Journal as _;
use crate::runtime::data::{MemoryClock, MemoryPicker, Record};
use crate::runtime::net::{Directory, SdkNet};
use crate::runtime::owner::probe::Bench;

#[tokio::test]
async fn two_of_four_contacts_move_to_keys_of_their_own_and_a_restart_keeps_it() {
    let mut scene = Scene::new(101).await;
    let text = proto::MessageId::from_bytes([7; 16]);
    let message: bridge::MessageId = text.into();
    // It waits: the contact has no session.
    scene.app.send(Action::SendText {
        address_id: page_address(1),
        contact_id: page_contact(1),
        message_id: message.clone(),
        text: bridge::MessageText::new("waiting").expect("the text is valid"),
    });
    until(
        &mut scene.app,
        |body| matches!(body, EventBody::Conversation(page) if page.messages.len() == 1),
    )
    .await;

    // The second one has a live session on the old address when it moves.
    let to_source = dialed(&scene.directory, scene.source);
    let mut old = served_by(scene.peer(2), to_source).await;

    let keys = scene.change(&[1, 2], Grouping::PerContact).await;
    within(async {
        let mut rest = [0; 64];
        while matches!(old.read(&mut rest).await, Ok(count) if count > 0) {}
    })
    .await;
    drop(old);
    let forgotten = within(scene.peer(2).forget(scene.source)).await;
    forgotten.expect("the old lane is released");
    let (first, at_first) = keys[&1].clone();
    let (second, at_second) = keys[&2].clone();
    assert_ne!(first, second);
    assert_ne!(at_first, at_second);
    assert!(![first, second].contains(&scene.source));

    // The conversation went with the contact, and so did its waiting text.
    scene.app.send(page(&at_first, 1));
    until(&mut scene.app, |body| {
        matches!(body, EventBody::Conversation(held) if held.address_id == at_first
            && held.messages.iter().any(|view| view.id == message))
    })
    .await;
    let to = dialed(&scene.directory, first);
    let opened = within(scene.peer(1).connect(to)).await.expect("admitted");
    let own = identity(scene.case, 11);
    let name = DisplayName::new("Raw").expect("the name is valid");
    let mut conversation = Conversation::new(&own, name, first);
    let (commands, mut inbox) = mpsc::channel(4);
    let (events, mut reported) = mpsc::channel(4);
    let session = tokio::spawn(async move {
        let stream = opened.into_stream();
        // It ends with the runtime.
        let _ = drive(&mut conversation, stream, &mut inbox, &events).await;
    });
    within(async {
        loop {
            let event = reported.recv().await.expect("the session goes on");
            if let ConversationEvent::Text(got) = event {
                assert_eq!(got.id(), text);
                return;
            }
        }
    })
    .await;
    let stored = DriverCommand::Stored(text);
    commands.send(stored).await.expect("the session takes it");
    until(&mut scene.app, |body| match body {
        EventBody::MessageState(view) => {
            view.address_id == at_first
                && view.message_id == message
                && view.state == MessageState::Delivered
        }
        _ => false,
    })
    .await;
    scene.check(&keys, &[1]).await;

    // The same after a restart over the same folder, without the raw session.
    session.abort();
    let _ = within(session).await;
    drop((commands, reported));
    let mut scene = scene.restart().await;
    let (mut serving, mut listed) = (false, false);
    until(&mut scene.app, |body| {
        serving |= all_serving(body, 3);
        if let EventBody::Rotations(view) = body {
            let groups = view.items.iter().flat_map(|item| &item.groups);
            let members: Vec<_> = groups.flat_map(|group| &group.contacts).collect();
            listed |= members.len() == 2
                && members
                    .iter()
                    .all(|member| member.progress == RotationProgress::Moved);
        }
        serving && listed
    })
    .await;
    scene.app.send(page(&at_first, 1));
    until(&mut scene.app, |body| {
        matches!(body, EventBody::Conversation(held)
            if held.messages.iter().any(|view| view.id == message
                && view.state == MessageState::Delivered))
    })
    .await;
    scene.check(&keys, &[]).await;
    scene.end().await;
}

#[tokio::test]
async fn contacts_of_one_group_share_a_new_key() {
    let mut scene = Scene::new(102).await;
    let keys = scene.change(&[1, 2], Grouping::OneNewKey).await;
    assert_eq!(keys[&1], keys[&2]);
    assert_ne!(keys[&1].0, scene.source);
    scene.check(&keys, &[]).await;
    scene.end().await;
}

#[tokio::test]
async fn a_partition_makes_one_key_for_each_of_its_groups() {
    let mut scene = Scene::new(103).await;
    let groups = vec![
        vec![page_contact(1), page_contact(2)],
        vec![page_contact(3)],
    ];
    let keys = scene.change(&[1, 2, 3], Grouping::Partition(groups)).await;
    assert_eq!(keys[&1], keys[&2]);
    assert_ne!(keys[&1].0, keys[&3].0);
    assert_ne!(keys[&1].1, keys[&3].1);
    scene.check(&keys, &[]).await;
    scene.end().await;
}

#[tokio::test]
async fn a_change_without_room_makes_no_key() {
    let folder = Folder::new();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    saved(&keys, &journal, 1, |model| {
        for index in 1..=8 {
            put(model, index, key(104, index as u8), TrustState::Accepted);
        }
        running(model, 1);
    })
    .await;
    let mut app = run_over(&folder, &Directory::default(), &keys, &journal);
    app.send(Action::PageReady);
    until(&mut app, |body| all_serving(body, 1)).await;
    let revision = journal.revision();
    // Eight new addresses beside the one that runs.
    let chosen: Vec<u64> = (1..=8).collect();
    let request = app.send(rotation_start(&chosen, Grouping::PerContact));
    let events = app.quiet().await;
    let refused = events
        .iter()
        .find(|event| event.request_id.as_ref() == Some(&request));
    let body = refused.map(|event| &event.body);
    assert_eq!(body, Some(&EventBody::Error(ErrorCode::TooManyRunning)));
    assert_eq!(keys.created.load(SeqCst), 0);
    assert_eq!(journal.revision(), revision, "nothing changed");
    within(app.handle.shutdown()).await;
}

#[tokio::test]
async fn a_contact_that_dials_before_its_move_is_applied_is_not_turned_away() {
    let folder = Folder::new();
    let directory = Directory::default();
    let file = folder.0.join("rotations");
    let net = SdkNet::direct(directory.clone()).with_rotations(file, Plain);
    let rotations = opened(&net).await;
    let contact = key(105, 11);
    let source = start(&net, 105, 1, &[contact]).await;
    let target = start(&net, 105, 2, &[contact]).await;
    let peer = raw_peer(105, 11, source.key).await;
    let change = plan(source.key, contact, target.key);
    let id = within(rotations.begin(change, WINDOW))
        .await
        .expect("begun");
    within(rotations.advance(id)).await.expect("advanced");
    let new = accept_move(&peer, &directory, source.key).await;
    assert_eq!(new, target.key);

    // The model as it is before the owner has seen the move.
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
    let keys = Arc::<TestKeys>::default();
    let mut bench = Bench::load(net.clone(), keys, journal).await;
    bench.rotations(rotations.clone());
    let Node {
        key: at,
        host,
        mut inbound,
        ..
    } = target;
    let address = state::AddressId::new(2);
    bench.identity(address, identity(105, 2));
    bench.host(address, host);
    let ready = Command {
        request_id: RequestId::new("r1").expect("the id is valid"),
        action: Action::PageReady,
    };
    bench.send(&encode_command(&ready).expect("the command is valid"));

    let opened = within(peer.connect(dialed(&directory, at))).await;
    let mut stream = opened.expect("admitted").into_stream();
    let arrived = within(inbound.recv()).await.expect("handed over");
    let events = decoded(bench.admit(arrived));
    assert!(events.iter().any(|event| matches!(&event.body,
        EventBody::ContactMoved(view) if view.contact_id == page_contact(1)
            && view.from_address_id == page_address(1)
            && view.to_address_id == page_address(2))));
    let mut byte = [0];
    let read = within(stream.read(&mut byte)).await.expect("read");
    assert!(read > 0, "the session was turned away");

    drop(stream);
    drop(bench);
    gone(peer).await;
    source.join().await;
    within(rotations.close()).await;
}

/// Holds every write after the first until the case drops the other end.
struct Gate {
    writes: AtomicU64,
    entered: mpsc::UnboundedSender<()>,
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl JournalSeal for Gate {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if self.writes.fetch_add(1, SeqCst) > 0 {
            let _ = self.entered.send(());
            let _ = lock(&self.release).recv();
        }
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

#[tokio::test]
async fn a_shutdown_during_an_advance_ends_cleanly() {
    let folder = Folder::new();
    let directory = Directory::default();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let contact = key(106, 11);
    let own = saved(&keys, &journal, 1, |model| {
        put(model, 1, contact, TrustState::Accepted);
        running(model, 1);
    })
    .await;
    let source = PeerKey::of(&own[0]);
    let (entered, mut writing) = mpsc::unbounded_channel();
    let (release, released) = std_mpsc::channel::<()>();
    let gate = Gate {
        writes: AtomicU64::new(0),
        entered,
        release: Mutex::new(released),
    };
    let file = folder.0.join("rotations");
    let lock_file = file.with_file_name("rotations.lock");
    let net = SdkNet::direct(directory.clone()).with_rotations(file, gate);
    let handle = Runtime::start(
        net,
        Arc::clone(&keys),
        Arc::clone(&journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut app = App {
        handle,
        keys,
        journal,
        sent: 0,
    };
    app.send(Action::PageReady);
    until(&mut app, |body| all_serving(body, 1)).await;
    let peer = raw_peer(106, 11, source).await;
    let mut session = served_by(&peer, dialed(&directory, source)).await;
    app.send(rotation_start(&[1], Grouping::PerContact));
    // The advance writes its offers.
    within(writing.recv()).await.expect("the write began");

    let shutdown = tokio::spawn(app.handle.shutdown());
    // The hosts stop although the advance has not returned from its write.
    within(async {
        let mut rest = [0; 64];
        while matches!(session.read(&mut rest).await, Ok(count) if count > 0) {}
    })
    .await;
    drop(release);
    within(shutdown).await.expect("the shutdown ends");
    assert!(free(&lock_file), "the rotation journal is closed");
    gone(peer).await;
}
