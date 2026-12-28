//! The file journal: group commit, the durable revision against what survives a stop, failed
//! writes, compaction, removed keys, the end of its thread and the owner over it. A held sync
//! and a watch order the steps; nothing sleeps.

mod gate;
mod import;
mod owner;
mod sweep;

use std::io::ErrorKind;
use std::thread;
use std::time::Duration;

use shaar::PeerKey;
use shaar::identity::Identity;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

use self::gate::Gated;
use super::vault::CHEAP;
use crate::core::DisplayName;
use crate::core::contacts::{ConversationId, KeyLabel};
use crate::core::proto::{MessageId, MessageText, TEXT_MAX_BYTES};
use crate::core::state::{AddressId, Command, Model, Snapshot};
use crate::runtime::data::{History, Journal, KeyStore, Record, Revision, Saved, StoreError};
use crate::store::Store;
use crate::store::disk::memory::{Entries, MemoryDisk, Unsynced};
use crate::store::disk::{Disk, DiskFile, Name};
use crate::store::journal::frame::WORDS;
use crate::store::journal::slots::{self, Sealer};
use crate::store::vault::{self, OpenError};

const WAIT: Duration = Duration::from_secs(20);

async fn within<T>(step: impl Future<Output = T>) -> T {
    timeout(WAIT, step).await.expect("the step ends in time")
}

/// A new store without a password on `disk`, with its empty journal.
fn create<D: Disk + Clone>(disk: &D) -> Store<D> {
    Store::create(disk.clone(), None, CHEAP).unwrap()
}

fn reopen<D: Disk + Clone>(disk: &D) -> Store<D> {
    Store::unlock(disk.clone(), None).unwrap()
}

fn message(conversation: u64, number: u64, text: &str) -> Record {
    let id = MessageId::from_bytes(u128::from(number).to_be_bytes());
    let text = MessageText::new(text).unwrap();
    History::default()
        .insert_incoming(ConversationId::new(conversation), id, number, text)
        .unwrap()
}

/// The numbers of the messages of a conversation.
fn held(saved: &Saved, conversation: u64) -> Vec<u64> {
    let entries = saved.history.entries(ConversationId::new(conversation));
    entries.map(|entry| entry.time).collect()
}

/// A model with one address for each of these key labels.
fn model(labels: &[&KeyLabel]) -> Snapshot {
    let mut model = Model::empty();
    for (number, label) in (1_u8..).zip(labels) {
        let command = Command::AddAddress {
            id: AddressId::new(u64::from(number)),
            label: name("Address"),
            key: PeerKey::of(&Identity::from_seed([number; 32])),
            key_label: (*label).clone(),
        };
        model.apply(command).unwrap();
    }
    model.snapshot()
}

fn name(text: &str) -> DisplayName {
    DisplayName::new(text).unwrap()
}

/// Whether `revision` became durable before the watch closed.
async fn saved(durable: &mut watch::Receiver<Revision>, revision: Revision) -> bool {
    within(durable.wait_for(|saved| *saved >= revision))
        .await
        .is_ok()
}

/// Returns once the writer thread has ended.
async fn closed(durable: &mut watch::Receiver<Revision>) {
    within(async { while durable.changed().await.is_ok() {} }).await;
}

/// What a restart finds when `disk` is left with this of its unsynced data.
async fn found(disk: &MemoryDisk, unsynced: Unsynced) -> Saved {
    let after = disk.crash(unsynced, Entries::Kept);
    let journal = reopen(&after).journal().unwrap();
    journal.load().await.unwrap()
}

/// The generation of the slot that a restart takes, and the removed labels it holds.
fn recovered(disk: &MemoryDisk) -> (u64, Vec<KeyLabel>) {
    let after = disk.crash(Unsynced::Applied, Entries::Kept);
    let unlocked = vault::unlock(&after, None).unwrap();
    let found = slots::recover(&after, &Sealer::new(&unlocked)).unwrap();
    (found.log.generation(), found.mirror.removed_keys().to_vec())
}

#[tokio::test]
async fn appends_are_saved_and_come_back_after_a_reopen() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let journal = store.journal().unwrap();
    assert!(!journal.torn());
    assert!(journal.load().await.unwrap().model.is_none());
    assert_eq!(journal.load().await.err(), Some(StoreError::Failed));
    let mut durable = journal.durable();
    assert_eq!(journal.append(Vec::new()), 0);
    assert_eq!(journal.append(vec![message(1, 1, "a")]), 1);
    assert!(saved(&mut durable, 1).await);
    let snapshot = model(&[&KeyLabel::new("key").unwrap()]);
    assert_eq!(journal.append(vec![Record::Model(snapshot.clone())]), 2);
    assert!(saved(&mut durable, 2).await);
    assert_eq!(journal.close(), Ok(()));
    drop(store);

    let store = reopen(&disk);
    let journal = store.journal().unwrap();
    assert!(!journal.torn());
    let loaded = journal.load().await.unwrap();
    assert!(loaded.model == Some(snapshot));
    assert_eq!(held(&loaded, 1), [1]);
    assert_eq!(journal.close(), Ok(()));
    drop(store);

    // A cut last batch is dropped and said.
    let mut slot = disk
        .open_write(Name::Slot(crate::store::disk::Slot::A))
        .unwrap();
    let size = slot.size().unwrap();
    slot.set_len(size - 1).unwrap();
    let journal = reopen(&disk).journal().unwrap();
    assert!(journal.torn());
    let loaded = journal.load().await.unwrap();
    assert!(loaded.model.is_none());
    assert_eq!(held(&loaded, 1), [1]);
}

#[tokio::test]
async fn a_held_flush_gathers_the_appends_into_one_batch() {
    let gated = Gated::new();
    let disk = gated.disk.clone();
    let store = create(&gated);
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    gated.gate.hold();
    let before = disk.operations();
    assert_eq!(journal.append(vec![message(1, 1, "a")]), 1);
    gated.gate.arrival(1).await;
    for number in 2..=11 {
        assert_eq!(journal.append(vec![message(1, number, "a")]), number);
    }
    assert_eq!(*durable.borrow(), 0);
    assert!(held(&found(&disk, Unsynced::Lost).await, 1).is_empty());

    gated.gate.pass_one();
    gated.gate.arrival(2).await;
    assert_eq!(*durable.borrow(), 1);
    assert_eq!(held(&found(&disk, Unsynced::Lost).await, 1), [1]);
    gated.gate.open();
    assert!(saved(&mut durable, 11).await);
    // Two frames in all: a write and a sync each.
    assert_eq!(disk.operations() - before, 4);
    let all: Vec<u64> = (1..=11).collect();
    assert_eq!(held(&found(&disk, Unsynced::Lost).await, 1), all);
}

#[tokio::test]
async fn a_batch_is_split_only_between_appends() {
    let gated = Gated::new();
    let disk = gated.disk.clone();
    let store = create(&gated);
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let text = "a".repeat(TEXT_MAX_BYTES);
    // Two of these fit one frame and three do not.
    let large = |conversation| -> Vec<Record> {
        (1..=60)
            .map(|number| message(conversation, number, &text))
            .collect()
    };
    gated.gate.hold();
    journal.append(vec![message(1, 1, "a")]);
    gated.gate.arrival(1).await;
    for conversation in 2..=4 {
        journal.append(large(conversation));
    }
    gated.gate.pass_one();
    gated.gate.arrival(2).await;
    assert_eq!(*durable.borrow(), 1);
    gated.gate.pass_one();
    gated.gate.arrival(3).await;
    assert_eq!(*durable.borrow(), 3);
    let after = found(&disk, Unsynced::Lost).await;
    let counts: Vec<usize> = (2..=4).map(|c| held(&after, c).len()).collect();
    assert_eq!(counts, [60, 60, 0]);
    gated.gate.open();
    assert!(saved(&mut durable, 4).await);
    // Under the floor of the size rule nothing is compacted.
    assert_eq!(recovered(&disk).0, 1);
}

#[tokio::test]
async fn a_failed_write_or_sync_ends_the_journal_and_takes_nothing_more() {
    // The write of the frame, then its sync.
    for failing in [1, 2] {
        let disk = MemoryDisk::new();
        let store = create(&disk);
        let journal = store.journal().unwrap();
        let mut durable = journal.durable();
        disk.fail_nth(failing, ErrorKind::StorageFull);
        assert_eq!(journal.append(vec![message(1, 1, "a")]), 1);
        closed(&mut durable).await;
        assert_eq!(*durable.borrow(), 0);
        let operations = disk.operations();
        assert_eq!(journal.append(vec![message(1, 2, "b")]), 2);
        assert_eq!(journal.queued(), 0);
        assert_eq!(disk.operations(), operations, "nothing is tried again");
        assert!(held(&found(&disk, Unsynced::Lost).await, 1).is_empty());
        assert_eq!(journal.close(), Err(StoreError::Failed));
    }
}

#[tokio::test]
async fn an_append_above_a_frame_ends_the_journal() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let text = "a".repeat(TEXT_MAX_BYTES);
    journal.append((1..=140).map(|n| message(1, n, &text)).collect());
    closed(&mut durable).await;
    assert_eq!(*durable.borrow(), 0);
    assert_eq!(journal.queued(), 0);
    assert!(held(&found(&disk, Unsynced::Lost).await, 1).is_empty());
}

#[tokio::test]
async fn durable_never_passes_what_survives_a_stop() {
    const APPENDS: u64 = 8;
    let text = "a".repeat(400);
    // Every changing call of a run with compactions fails once.
    for failed in 1..100 {
        let disk = MemoryDisk::new();
        let store = create(&disk);
        let journal = store.journal_over(1024).unwrap();
        let mut durable = journal.durable();
        let start = disk.operations();
        disk.fail_nth(failed, ErrorKind::StorageFull);
        for number in 1..=APPENDS {
            let revision = journal.append(vec![message(1, number, &text)]);
            if !saved(&mut durable, revision).await {
                break;
            }
        }
        drop(journal);
        closed(&mut durable).await;
        let acknowledged = *durable.borrow();
        let reached = disk.operations() >= start + failed;
        for unsynced in [
            Unsynced::Lost,
            Unsynced::Zeroed,
            Unsynced::ZeroHead(WORDS),
            Unsynced::Applied,
        ] {
            let numbers = held(&found(&disk, unsynced).await, 1);
            let count = numbers.len() as u64;
            assert!(count >= acknowledged, "{failed} {unsynced:?}");
            assert_eq!(numbers, (1..=count).collect::<Vec<_>>());
        }
        if !reached {
            assert_eq!(acknowledged, APPENDS);
            return;
        }
    }
    panic!("the run has more steps than were failed");
}

#[tokio::test]
async fn a_slot_that_outgrows_its_snapshot_is_compacted() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let journal = store.journal_over(1024).unwrap();
    let mut durable = journal.durable();
    let text = "a".repeat(400);
    for number in 1..=12 {
        let revision = journal.append(vec![message(1, number, &text)]);
        assert!(saved(&mut durable, revision).await);
    }
    assert_eq!(journal.close(), Ok(()));
    let generation = recovered(&disk).0;
    // Compacted again and again, but not at every append.
    assert!((3..12).contains(&generation), "{generation}");
    let all: Vec<u64> = (1..=12).collect();
    assert_eq!(held(&found(&disk, Unsynced::Lost).await, 1), all);
}

#[tokio::test]
async fn a_removal_compacts_and_its_key_file_goes() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let keys = store.keys();
    let (label, _) = keys.create().await.unwrap();
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let revision = journal.append(vec![Record::Model(model(&[&label]))]);
    assert!(saved(&mut durable, revision).await);
    assert_eq!(recovered(&disk).0, 1);
    let revision = journal.append(vec![Record::Model(model(&[]))]);
    assert!(saved(&mut durable, revision).await);
    // A dropped history is a removal too.
    journal.append(vec![message(1, 1, "a")]);
    journal.append(vec![Record::Dropped(ConversationId::new(1))]);
    assert_eq!(journal.close(), Ok(()));
    assert_eq!(recovered(&disk), (3, Vec::new()));
    // Nobody but the journal deleted it.
    assert_eq!(keys.load(&label).await.err(), Some(StoreError::Missing));
}

#[tokio::test]
async fn a_label_stays_while_its_file_does_and_a_start_removes_both() {
    let gated = Gated::new();
    let disk = gated.disk.clone();
    let store = create(&gated);
    let keys = store.keys();
    let (label, _) = keys.create().await.unwrap();
    gated.gate.set(|held| held.keeps_keys = true);
    let journal = store.journal().unwrap();
    journal.append(vec![Record::Model(model(&[&label]))]);
    journal.append(vec![Record::Model(model(&[]))]);
    assert_eq!(journal.close(), Ok(()));
    assert_eq!(recovered(&disk), (2, vec![label.clone()]));
    assert!(keys.load(&label).await.is_ok());
    drop((store, keys));

    gated.gate.set(|held| held.keeps_keys = false);
    let store = reopen(&gated);
    let journal = store.journal().unwrap();
    // Gone before the journal is handed out, and then from the disk's labels too.
    let load = store.keys().load(&label).await;
    assert_eq!(load.err(), Some(StoreError::Missing));
    assert_eq!(journal.close(), Ok(()));
    assert_eq!(recovered(&disk), (3, Vec::new()));
}

#[tokio::test]
async fn a_key_file_goes_only_once_the_frame_of_its_removal_is_synced() {
    let gated = Gated::new();
    let store = create(&gated);
    let keys = store.keys();
    let (label, _) = keys.create().await.unwrap();
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let revision = journal.append(vec![Record::Model(model(&[&label]))]);
    assert!(saved(&mut durable, revision).await);
    gated.gate.hold();
    journal.append(vec![Record::Model(model(&[]))]);
    gated.gate.arrival(1).await;
    assert!(keys.load(&label).await.is_ok(), "the removal is not synced");
    gated.gate.open();
    assert_eq!(journal.close(), Ok(()));
    assert_eq!(keys.load(&label).await.err(), Some(StoreError::Missing));
}

#[tokio::test]
async fn a_changed_key_label_compacts_and_the_old_file_goes() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let keys = store.keys();
    let (old, _) = keys.create().await.unwrap();
    let (new, _) = keys.create().await.unwrap();
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let revision = journal.append(vec![Record::Model(model(&[&old]))]);
    assert!(saved(&mut durable, revision).await);
    // The same address under another label: nothing else is removed.
    journal.append(vec![Record::Model(model(&[&new]))]);
    assert_eq!(journal.close(), Ok(()));
    assert_eq!(recovered(&disk), (2, Vec::new()));
    assert_eq!(keys.load(&old).await.err(), Some(StoreError::Missing));
    assert!(keys.load(&new).await.is_ok());
}

#[tokio::test]
async fn a_start_pays_the_compaction_that_a_stopped_run_owes() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let (label, _) = store.keys().create().await.unwrap();
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    let revision = journal.append(vec![Record::Model(model(&[&label]))]);
    assert!(saved(&mut durable, revision).await);
    // The frame of the removal and its sync happen; nothing after them does.
    disk.stop_after(2);
    let revision = journal.append(vec![Record::Model(model(&[]))]);
    assert!(saved(&mut durable, revision).await);
    closed(&mut durable).await;

    let after = disk.crash(Unsynced::Lost, Entries::Kept);
    assert_eq!(recovered(&after), (1, vec![label.clone()]));
    let store = reopen(&after);
    let journal = store.journal().unwrap();
    let load = store.keys().load(&label).await;
    assert_eq!(load.err(), Some(StoreError::Missing));
    assert_eq!(journal.close(), Ok(()));
    assert_eq!(recovered(&after), (2, Vec::new()));
}

#[tokio::test]
async fn the_writer_ends_with_its_journal_also_with_a_held_flush() {
    let gated = Gated::new();
    let store = create(&gated);
    // With nothing queued.
    let mut durable = store.journal().unwrap().durable();
    closed(&mut durable).await;

    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    gated.gate.hold();
    journal.append(vec![message(1, 1, "a")]);
    gated.gate.arrival(1).await;
    journal.append(vec![message(1, 2, "b")]);
    // Dropping does not wait.
    drop(journal);
    assert!(durable.has_changed().is_ok(), "the writer is still there");
    gated.gate.open();
    closed(&mut durable).await;
    assert_eq!(*durable.borrow(), 2);
    drop(store);
    // The lock of the folder is free again.
    let journal = reopen(&gated).journal().unwrap();
    assert_eq!(held(&journal.load().await.unwrap(), 1), [1, 2]);
}

#[tokio::test]
async fn close_waits_for_what_is_queued_and_one_writer_lives_at_a_time() {
    let gated = Gated::new();
    let store = create(&gated);
    let journal = store.journal().unwrap();
    assert_eq!(store.journal().err(), Some(OpenError::InUse));
    let durable = journal.durable();
    gated.gate.hold();
    journal.append(vec![message(1, 1, "a")]);
    gated.gate.arrival(1).await;
    journal.append(vec![message(1, 2, "b")]);
    // A thread of its own: a close that never returns fails the case, and holds no runtime.
    let (begun, has_begun) = oneshot::channel();
    let (done, mut returned) = oneshot::channel();
    thread::spawn(move || {
        begun.send(()).ok();
        let result = journal.close();
        done.send((result, *durable.borrow())).ok();
    });
    within(has_begun).await.unwrap();
    assert!(returned.try_recv().is_err(), "the writer is held");
    gated.gate.open();
    // With what was durable when it returned.
    assert_eq!(within(returned).await.unwrap(), (Ok(()), 2));
    assert!(store.journal().is_ok());
}

#[tokio::test]
async fn finishing_returns_only_once_the_writer_has_let_the_store_go() {
    let gated = Gated::new();
    let store = create(&gated);
    let journal = store.journal().unwrap();
    gated.gate.hold();
    journal.append(vec![message(1, 1, "a")]);
    gated.gate.arrival(1).await;
    let finishing = tokio::spawn(journal.finish());
    tokio::task::yield_now().await;
    assert!(!finishing.is_finished());
    gated.gate.open();
    within(finishing).await.unwrap();
    drop(store);
    let journal = reopen(&gated).journal().unwrap();
    assert_eq!(held(&journal.load().await.unwrap(), 1), [1]);
}

#[tokio::test]
async fn a_writer_that_panics_lets_the_store_go_before_the_watch_closes() {
    let gated = Gated::new();
    let store = create(&gated);
    let journal = store.journal().unwrap();
    let mut durable = journal.durable();
    // The writer holds the last share of the store.
    drop(store);
    gated.gate.watch_release(journal.durable());
    gated.gate.set(|held| held.panics = true);
    journal.append(vec![message(1, 1, "a")]);
    closed(&mut durable).await;
    assert_eq!(gated.gate.open_at_release(), Some(true));
    assert_eq!(journal.queued(), 0);
    assert_eq!(journal.close(), Err(StoreError::Failed));
    gated.gate.set(|held| held.panics = false);
    assert!(reopen(&gated).journal().is_ok());
}

#[tokio::test]
async fn the_router_mapping_setting_is_off_in_a_new_store_and_survives_a_reopen() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let journal = store.journal().unwrap();
    assert!(journal.load().await.unwrap().model.is_none());
    let mut durable = journal.durable();
    let mut snapshot = model(&[]);
    assert!(!snapshot.router_mapping);
    snapshot.router_mapping = true;
    let revision = journal.append(vec![Record::Model(snapshot.clone())]);
    assert!(saved(&mut durable, revision).await);
    assert_eq!(journal.close(), Ok(()));
    drop(store);

    let store = reopen(&disk);
    let journal = store.journal().unwrap();
    assert!(journal.load().await.unwrap().model == Some(snapshot));
    assert_eq!(journal.close(), Ok(()));
}

mod requests;
