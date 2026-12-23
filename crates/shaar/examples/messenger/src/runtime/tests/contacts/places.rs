//! Which keys a starting address names for the fallback places of its Server.

use std::sync::Arc;

use shaar::{AllowList, PeerKey, SdkError};
use tokio::sync::mpsc;

use super::super::scripted::ScriptNet;
use super::super::{TestJournal, TestKeys, identity, within};
use super::{HOME, app_on, peer, put, saved};
use crate::bridge::{Action, MessageDirection};
use crate::core::contacts::{ContactId, ConversationId, TrustState};
use crate::core::proto::{MessageId, MessageText};
use crate::core::state::{self, Model, RunState};
use crate::runtime::data::{DeliveryState, Entry, Journal, MemoryPicker, Record};
use crate::runtime::net::{Directory, Inbox, Net, SdkNet};

/// The keys of the contacts 1 to `count`, ascending, so that a later contact holds a higher
/// key.
fn ascending(count: u8) -> Vec<PeerKey> {
    let mut keys: Vec<PeerKey> = (1..=count).map(peer).collect();
    keys.sort_unstable();
    keys
}

/// Accepted contacts 1 and up, holding `keys` in order.
fn accepted(model: &mut Model, keys: &[PeerKey]) {
    for (id, &key) in (1..).zip(keys) {
        put(model, id, key, TrustState::Accepted);
    }
}

/// A message of the conversation of contact `contact` that entered the history at `time`.
fn message(contact: u64, time: u64) -> Record {
    let entry = Entry {
        id: MessageId::from_bytes([1; 16]),
        direction: MessageDirection::Incoming,
        text: MessageText::new("hi").expect("the text is valid"),
        time,
        state: DeliveryState::Delivered,
    };
    Record::Appended(ConversationId::new(contact), entry)
}

/// Starts a saved address with the contacts of `shape` and the history of `records`; what
/// its host was told to name. The address is paused, so that it dials nobody.
async fn named_by(shape: impl FnOnce(&mut Model), records: Vec<Record>) -> Vec<PeerKey> {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let own = saved(&keys, &journal, 1, |model| {
        shape(model);
        let paused = state::Command::SetWanted {
            address: HOME,
            wanted: RunState::Paused,
        };
        model.apply(paused).expect("the address is wanted");
    })
    .await
    .remove(0);
    journal.memory.append(records);
    let net = ScriptNet::default();
    let picker = MemoryPicker::default();
    let mut app = app_on(net.clone(), picker, keys, journal);
    app.ask(Action::PageReady).await;
    net.places(PeerKey::of(&own)).expect("the host was started")
}

#[tokio::test(start_paused = true)]
async fn the_sixteen_most_recently_active_contacts_are_named_the_highest_key_among_them() {
    let keys = ascending(20);
    // The higher the key, the later the message: the reverse of the public-key order.
    let mut records: Vec<Record> = (2..=20).map(|id| message(id, id)).collect();
    records.extend((21..=23).map(|id| message(id, 100)));
    let shape = |model: &mut Model| {
        accepted(model, &keys);
        put(model, 21, peer(21), TrustState::Blocked);
        put(model, 22, peer(22), TrustState::Pending);
        put(model, 23, peer(23), TrustState::Accepted);
        let cut = state::Command::CutKey {
            address: HOME,
            key: peer(23),
        };
        model.apply(cut).expect("the key is cut");
    };

    let expected: Vec<PeerKey> = keys[4..].iter().rev().copied().collect();
    assert_eq!(named_by(shape, records).await, expected);
}

#[tokio::test(start_paused = true)]
async fn contacts_without_a_message_come_last_the_newest_added_first() {
    let keys = ascending(18);
    let shape = |model: &mut Model| accepted(model, &keys);

    let mut expected = vec![keys[0]];
    expected.extend(keys[3..].iter().rev());
    assert_eq!(named_by(shape, vec![message(1, 5)]).await, expected);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_named_while_every_admitted_key_has_a_place() {
    let keys = ascending(16);
    let shape = |model: &mut Model| {
        accepted(model, &keys);
        put(model, 17, peer(17), TrustState::Blocked);
    };

    assert!(named_by(shape, vec![message(1, 5)]).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_contact_keeps_its_place_under_its_new_key() {
    let keys = ascending(17);
    let records: Vec<Record> = (1..=17).map(|id| message(id, id)).collect();
    let shape = |model: &mut Model| {
        accepted(model, &keys);
        let contact = ContactId::new(17);
        let key = peer(30);
        for command in [
            state::Command::AddKey { contact, key },
            state::Command::SetCurrentKey { contact, key },
        ] {
            model.apply(command).expect("the key is changed");
        }
    };

    // Its former key is admitted too and waits behind the sixteen contacts.
    let mut expected = vec![peer(30)];
    expected.extend(keys[1..16].iter().rev());
    assert_eq!(named_by(shape, records).await, expected);
}

#[tokio::test]
async fn the_sdk_network_hands_the_names_to_its_server() {
    let net = SdkNet::direct(Directory::default());
    let (sender, _inbound) = mpsc::channel(1);
    let inbox = Inbox::new(HOME, sender);
    // A name outside the list is what the builder refuses.
    let names = vec![peer(1)];
    let start = net.start(
        identity(60, 1),
        AllowList::empty(),
        names,
        false,
        false,
        inbox,
    );
    assert!(matches!(
        within(start).await,
        Err(SdkError::Setup(
            "fallback_priority names a key outside the allow list"
        ))
    ));
}
