//! Imports save the whole model and may reconcile pending requests.

use super::*;
use crate::core::contacts::{
    ContactId, ContactPhase, ContactSnapshot, MAX_KEYS_PER_CONTACT, TrustState,
};
use crate::core::state::{AddressSnapshot, RequestRow, RunState};

fn key(number: u32) -> PeerKey {
    let mut seed = [5; 32];
    seed[..4].copy_from_slice(&number.to_be_bytes());
    PeerKey::of(&Identity::from_seed(seed))
}

/// An imported model of `contacts` contacts of 16 keys; 1000 of them are above one frame.
fn imported_model(contacts: u64) -> Snapshot {
    let keys: Vec<PeerKey> = (0..4000).map(key).collect();
    let mut snapshot = model(&[]);
    snapshot.key_limit = MAX_KEYS_PER_CONTACT;
    for address in 0..4_u64 {
        let label = KeyLabel::new(&format!("large-{address}")).unwrap();
        snapshot.addresses.push(AddressSnapshot {
            id: AddressId::new(address + 1),
            label: name("Address"),
            key: key(10_000 + address as u32),
            key_label: label,
            wanted: RunState::Stopped,
            requests_on: true,
        });
    }
    for number in 0..contacts {
        let at = (number % 250) as usize * 16;
        let held = keys[at..at + 16].to_vec();
        snapshot.contacts.push(ContactSnapshot {
            id: ContactId::new(number + 1),
            conversation: ConversationId::new(number + 1),
            address: AddressId::new(number / 250 + 1),
            name: name(&"n".repeat(64)),
            current: held[0],
            keys: held,
            trust: TrustState::Accepted,
            phase: ContactPhase::Active,
            spent: Vec::new(),
            offered: None,
        });
    }
    snapshot
}

#[tokio::test]
async fn an_import_above_one_frame_is_saved_and_later_changes_follow_it() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let first = journal.append(vec![message(1, 1, "before")]);
    let imported = imported_model(1000);
    let second = journal.append(vec![Record::Import(imported.clone())]);
    let mut renamed = imported.clone();
    renamed.addresses[0].label = name("Renamed");
    let third = journal.append(vec![Record::Model(renamed.clone())]);
    assert!(first < second && second < third);
    assert!(saved(&mut durable, third).await);
    assert_eq!(journal.close(), Ok(()));
    drop(store);

    let journal = reopen(&disk).journal().unwrap();
    let loaded = journal.load().await.unwrap();
    assert!(loaded.model == Some(renamed));
    assert_eq!(held(&loaded, 1), [1]);
}

#[tokio::test]
async fn importing_a_contact_reconciles_its_pending_request() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let imported = imported_model(1);
    let mut before = imported.clone();
    let contact = before.contacts.pop().unwrap();
    before.requests.push(RequestRow {
        address: contact.address,
        key: contact.current,
        first: 111,
    });
    let first = journal.append(vec![Record::Model(before)]);
    assert!(saved(&mut durable, first).await);
    let second = journal.append(vec![Record::Import(imported.clone())]);
    assert!(saved(&mut durable, second).await);
    assert_eq!(journal.close(), Ok(()));
    drop(store);

    let journal = reopen(&disk).journal().unwrap();
    assert!(journal.load().await.unwrap().model == Some(imported));
}

#[tokio::test]
async fn an_import_that_would_remove_is_refused_and_changes_nothing() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let label = KeyLabel::new("kept").unwrap();
    let before = model(&[&label]);
    let first = journal.append(vec![Record::Model(before.clone())]);
    assert!(saved(&mut durable, first).await);
    let second = journal.append(vec![Record::Import(model(&[]))]);
    assert!(!saved(&mut durable, second).await);
    assert!(journal.close().is_err());
    drop(store);

    let journal = reopen(&disk).journal().unwrap();
    assert!(journal.load().await.unwrap().model == Some(before));
}

#[tokio::test]
async fn a_stop_at_any_step_of_an_import_leaves_the_old_model_or_the_new() {
    // The steps do not depend on the size, and every stop reads the model back four times.
    let imported = imported_model(8);
    let mut ended = false;
    for step in 0..200 {
        let disk = MemoryDisk::new();
        let store = create(&disk);
        let journal = store.journal().unwrap();
        let mut durable = journal.durable();
        let start = disk.operations();
        disk.stop_after(step);
        let revision = journal.append(vec![Record::Import(imported.clone())]);
        let acknowledged = saved(&mut durable, revision).await;
        drop(journal);
        closed(&mut durable).await;
        ended = disk.operations() <= start + step;
        for unsynced in [Unsynced::Lost, Unsynced::Applied] {
            for entries in [Entries::Lost, Entries::Kept] {
                let after = disk.crash(unsynced, entries);
                let journal = reopen(&after).journal().unwrap();
                let loaded = journal.load().await.unwrap().model;
                let whole = loaded == Some(imported.clone());
                assert!(whole || loaded.is_none(), "a part of an import: {step}");
                assert!(whole || !acknowledged, "an import is lost: {step}");
            }
        }
        if ended {
            assert!(acknowledged);
            break;
        }
    }
    assert!(ended, "the run has more steps than were stopped");
}
