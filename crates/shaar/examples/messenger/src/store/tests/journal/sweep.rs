//! The crash points across the layers, which no sweep of one layer meets: a stop, or a torn
//! write and a failed call, at each changing call of a run that makes two addresses, saves a
//! contact and a message and removes an address with its key.

use super::*;
use crate::core::contacts::ContactId;

/// The append that removes the second address.
const REMOVAL: usize = 5;
/// The appends of the run.
const APPENDS: u64 = 6;

fn address(number: u8, label: &KeyLabel) -> Command {
    Command::AddAddress {
        id: AddressId::new(u64::from(number)),
        label: name("Address"),
        key: PeerKey::of(&Identity::from_seed([number; 32])),
        key_label: label.clone(),
    }
}

/// The records of the run, one append each.
fn script(first: &KeyLabel, second: &KeyLabel) -> Vec<Vec<Record>> {
    let mut model = Model::empty();
    let mut change = |command| {
        model.apply(command).unwrap();
        Record::Model(model.snapshot())
    };
    let conversation = ConversationId::new(1);
    let contact = Command::AddContact {
        id: ContactId::new(1),
        address: AddressId::new(2),
        conversation,
        name: name("Bob"),
        key: PeerKey::of(&Identity::from_seed([9; 32])),
    };
    let removal = Command::RemoveAddress {
        address: AddressId::new(2),
    };
    vec![
        vec![change(address(1, first))],
        // Kept after the removal, so that no later state equals an earlier one.
        vec![change(address(2, second)), message(4, 4, "k")],
        vec![change(contact)],
        vec![message(1, 1, "a")],
        vec![change(removal), Record::Dropped(conversation)],
        vec![message(2, 2, "b")],
    ]
}

/// A restart of `disk`: it holds what was acknowledged, every address has its key, a removed
/// key is gone, and what is appended now is there at the next restart.
async fn restart(
    disk: &MemoryDisk,
    states: &[Saved],
    acknowledged: u64,
    removed: Option<&KeyLabel>,
    case: &str,
) {
    let store = reopen(disk);
    let journal = store.journal().unwrap();
    let loaded = journal.load().await.unwrap();
    let kept = states.iter().position(|state| *state == loaded);
    let kept = kept.unwrap_or_else(|| panic!("a state of no append: {case}"));
    assert!(kept as u64 >= acknowledged, "{case}");
    let keys = store.keys();
    for address in loaded.model.iter().flat_map(|model| &model.addresses) {
        let key = keys.load(&address.key_label).await;
        assert!(key.is_ok(), "an address without its key: {case}");
    }
    if let Some(label) = removed
        && kept >= REMOVAL
    {
        let key = keys.load(label).await;
        assert_eq!(key.err(), Some(StoreError::Missing), "{case}");
    }
    journal.append(vec![message(3, 3, "c")]);
    assert_eq!(journal.close(), Ok(()), "{case}");
    drop((store, keys));
    let journal = reopen(disk).journal().unwrap();
    assert_eq!(held(&journal.load().await.unwrap(), 3), [3], "{case}");
}

#[tokio::test]
async fn a_removal_keeps_the_promises_of_the_store_at_every_step() {
    for torn in [false, true] {
        let mut ended = false;
        for step in 0..200 {
            let disk = MemoryDisk::new();
            let store = create(&disk);
            let keys = store.keys();
            let journal = store.journal_over(1024).unwrap();
            let mut durable = journal.durable();
            let start = disk.operations();
            if torn {
                disk.fail_nth(step + 1, ErrorKind::StorageFull);
            } else {
                disk.stop_after(step);
            }
            // The state after each append.
            let mut states = vec![Saved::default()];
            let mut removed = None;
            if let (Ok((first, _)), Ok((second, _))) = (keys.create().await, keys.create().await) {
                for records in script(&first, &second) {
                    let mut next = states[states.len() - 1].clone();
                    for record in records.clone() {
                        next.apply(record).unwrap();
                    }
                    states.push(next);
                    let revision = journal.append(records);
                    if !saved(&mut durable, revision).await {
                        break;
                    }
                }
                removed = Some(second);
            }
            drop(journal);
            closed(&mut durable).await;
            let acknowledged = *durable.borrow();
            ended = disk.operations() <= start + step;
            for unsynced in [
                Unsynced::Lost,
                Unsynced::Zeroed,
                Unsynced::ZeroHead(WORDS),
                Unsynced::Applied,
            ] {
                for entries in [Entries::Lost, Entries::Kept] {
                    let after = disk.crash(unsynced, entries);
                    let case = format!("{torn} {step} {unsynced:?} {entries:?}");
                    restart(&after, &states, acknowledged, removed.as_ref(), &case).await;
                }
            }
            if ended {
                assert_eq!(acknowledged, APPENDS);
                break;
            }
        }
        assert!(ended, "the run has more steps than were stopped");
    }
}
