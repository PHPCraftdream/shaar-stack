//! The key files: the `KeyStore` contract across a reopen, what a file is bound to, every stop
//! and failed call of create and delete, and that nothing secret is shown.

mod bundle;

use std::io::ErrorKind;

use shaar::identity::Identity;

use super::vault::{CHEAP, copy, file, made, no_nonce, no_random, put, restarts};
use crate::core::contacts::KeyLabel;
use crate::runtime::data::{KeyStore, StoreError};
use crate::store::Store;
use crate::store::disk::memory::{Entries, MemoryDisk, Unsynced};
use crate::store::disk::tests::TempFolder;
use crate::store::disk::{Disk, KeyName, Name, RealDisk};
use crate::store::keys::FileKeys;
use crate::store::seal::Random;
use crate::store::vault::{OpenError, change_password};

/// The store of `disk`, opened with `password`.
fn open(disk: &MemoryDisk, password: &str) -> Store<MemoryDisk> {
    Store::unlock(disk.clone(), Some(password)).unwrap()
}

/// The keys of a new store on a new disk.
fn new_keys() -> (MemoryDisk, FileKeys<MemoryDisk>) {
    let disk = made(Some("pw"));
    let keys = open(&disk, "pw").keys();
    (disk, keys)
}

fn name(label: &KeyLabel) -> Name {
    Name::Key(KeyName::parse(label.as_str()).expect("a label of the store"))
}

fn same(one: &Identity, other: &Identity) -> bool {
    *one.export_text().unwrap() == *other.export_text().unwrap()
}

#[tokio::test]
async fn a_key_is_kept_across_a_reopen_and_forgotten_on_delete() {
    let disk = made(Some("first"));
    let keys = open(&disk, "first").keys();
    let (label, identity) = keys.create().await.unwrap();
    let (second, other) = keys.create().await.unwrap();
    assert_ne!(label, second);
    assert!(!same(&identity, &other));
    assert!(same(&keys.load(&label).await.unwrap(), &identity));
    drop(keys);

    change_password(&disk, Some("first"), Some("second"), CHEAP).unwrap();
    let keys = open(&disk, "second").keys();
    assert!(same(&keys.load(&label).await.unwrap(), &identity));
    assert!(same(&keys.load(&second).await.unwrap(), &other));

    assert_eq!(keys.delete(&label).await, Ok(()));
    assert_eq!(keys.load(&label).await.err(), Some(StoreError::Missing));
    assert_eq!(keys.delete(&label).await, Ok(()));
    assert!(keys.load(&second).await.is_ok());
}

#[tokio::test]
async fn a_key_file_has_a_fixed_size_and_tells_nothing() {
    let (disk, keys) = new_keys();
    let (label, identity) = keys.create().await.unwrap();
    let (second, _) = keys.create().await.unwrap();
    let bytes = file(&disk, name(&label)).unwrap();
    let other = file(&disk, name(&second)).unwrap();
    assert_eq!((bytes.len(), other.len()), (113, 113));
    assert_eq!(&bytes[..9], b"SHAARMKY\x01");
    assert_ne!(bytes[9..33], other[9..33], "nonce");

    let text = identity.export_text().unwrap();
    let public = identity.public_key_bytes();
    assert!(
        !bytes
            .windows(text.len())
            .any(|part| part == text.as_bytes())
    );
    assert!(!bytes.windows(32).any(|part| part == public));
    // The label is not taken from the public key.
    let taken = KeyName::new(public[..16].try_into().unwrap());
    assert_ne!(KeyName::parse(label.as_str()), Some(taken));
    assert_eq!(label.as_str().len(), 37);
}

#[tokio::test]
async fn a_swapped_renamed_cut_changed_or_foreign_file_is_refused() {
    let (disk, keys) = new_keys();
    let (first, identity) = keys.create().await.unwrap();
    let (second, _) = keys.create().await.unwrap();
    let one = file(&disk, name(&first)).unwrap();
    let two = file(&disk, name(&second)).unwrap();
    let refused = Some(StoreError::Failed);

    put(&disk, name(&first), &two);
    put(&disk, name(&second), &one);
    assert_eq!(keys.load(&first).await.err(), refused, "swapped");
    assert_eq!(keys.load(&second).await.err(), refused, "swapped");

    let elsewhere = KeyLabel::new(&KeyName::new([5; 16]).label()).unwrap();
    put(&disk, name(&elsewhere), &one);
    assert_eq!(keys.load(&elsewhere).await.err(), refused, "renamed");

    for length in 0..one.len() {
        put(&disk, name(&first), &one[..length]);
        assert_eq!(keys.load(&first).await.err(), refused, "cut at {length}");
    }
    let mut longer = one.clone();
    longer.push(0);
    put(&disk, name(&first), &longer);
    assert_eq!(keys.load(&first).await.err(), refused, "longer");
    for index in 0..one.len() {
        let mut bad = one.clone();
        bad[index] ^= 0x01;
        put(&disk, name(&first), &bad);
        assert_eq!(keys.load(&first).await.err(), refused, "byte {index}");
    }
    put(&disk, name(&first), &one);
    assert!(same(&keys.load(&first).await.unwrap(), &identity));

    // The same password and label, another vault.
    let (other_disk, other_keys) = new_keys();
    put(&other_disk, name(&first), &one);
    assert_eq!(other_keys.load(&first).await.err(), refused, "foreign");
}

#[tokio::test]
async fn a_label_of_another_form_names_no_file() {
    let (disk, keys) = new_keys();
    let operations = disk.operations();
    for text in [
        "..",
        ".",
        "addr-..",
        "vault",
        "addr-0123456789ABCDEF0123456789ABCDEF",
    ] {
        let label = KeyLabel::new(text).unwrap();
        assert_eq!(keys.load(&label).await.err(), Some(StoreError::Missing));
        assert_eq!(keys.delete(&label).await, Ok(()));
        assert_eq!(keys.purge([&label]), Ok(()));
    }
    assert_eq!(disk.operations(), operations);
}

#[tokio::test]
async fn a_purge_removes_the_files_of_removed_keys_for_good() {
    let (disk, keys) = new_keys();
    let (first, _) = keys.create().await.unwrap();
    let (kept, _) = keys.create().await.unwrap();
    let (third, _) = keys.create().await.unwrap();
    let never = KeyLabel::new(&KeyName::new([9; 16]).label()).unwrap();
    let gone = [first.clone(), never, third.clone()];

    disk.fail_nth(1, ErrorKind::PermissionDenied);
    assert_eq!(keys.purge(&gone), Err(StoreError::Failed));
    assert!(file(&disk, name(&first)).is_some());
    assert_eq!(file(&disk, name(&third)), None, "the others still go");

    assert_eq!(keys.purge(&gone), Ok(()));
    let after = disk.crash(Unsynced::Lost, Entries::Lost);
    assert_eq!(file(&after, name(&first)), None);
    assert_eq!(file(&after, name(&third)), None);
    assert!(file(&after, name(&kept)).is_some());

    let operations = disk.operations();
    assert_eq!(keys.purge(std::iter::empty()), Ok(()));
    assert_eq!(disk.operations(), operations);
}

/// The changing calls of one creation on a store like `base`.
async fn calls_to_create(base: &MemoryDisk) -> u64 {
    let disk = copy(base);
    let keys = open(&disk, "pw").keys();
    let before = disk.operations();
    keys.create().await.unwrap();
    disk.operations() - before
}

#[tokio::test]
async fn a_key_that_was_returned_survives_any_stop() {
    let base = made(Some("pw"));
    let calls = calls_to_create(&base).await;
    for stop in 0..=calls {
        let disk = copy(&base);
        let keys = open(&disk, "pw").keys();
        disk.stop_after(stop);
        let created = keys.create().await;
        assert_eq!(created.is_ok(), stop == calls, "stop {stop}");
        for after in restarts(&disk) {
            let keys = open(&after, "pw").keys();
            if let Ok((label, identity)) = &created {
                assert!(same(&keys.load(label).await.unwrap(), identity));
            }
            let (label, identity) = keys.create().await.unwrap();
            assert!(same(&keys.load(&label).await.unwrap(), &identity));
        }
    }
}

#[tokio::test]
async fn a_failed_call_in_create_leaves_no_file() {
    let base = made(Some("pw"));
    for nth in 1..=calls_to_create(&base).await {
        let disk = copy(&base);
        let keys = open(&disk, "pw").keys();
        disk.fail_nth(nth, ErrorKind::StorageFull);
        assert_eq!(
            keys.create().await.err(),
            Some(StoreError::Failed),
            "call {nth}"
        );
        assert!(disk.keys_empty().unwrap(), "call {nth}");
        assert!(keys.create().await.is_ok());
    }
}

#[tokio::test]
async fn after_a_stop_in_delete_a_confirmed_removal_stays() {
    let (base, keys) = new_keys();
    let (label, identity) = keys.create().await.unwrap();
    let base = copy(&base);
    // The removal and the folder sync.
    let calls = 2;
    for stop in 0..=calls {
        let disk = copy(&base);
        let keys = open(&disk, "pw").keys();
        disk.stop_after(stop);
        let deleted = keys.delete(&label).await;
        assert_eq!(deleted.is_ok(), stop == calls, "stop {stop}");
        for after in restarts(&disk) {
            let keys = open(&after, "pw").keys();
            match keys.load(&label).await {
                Ok(found) => {
                    assert!(deleted.is_err(), "stop {stop}");
                    assert!(same(&found, &identity));
                }
                Err(error) => assert_eq!(error, StoreError::Missing),
            }
            // The journal remembers the label and purges it at the start.
            assert_eq!(keys.purge([&label]), Ok(()));
            let again = after.crash(Unsynced::Lost, Entries::Lost);
            assert_eq!(file(&again, name(&label)), None);
        }
    }
}

#[tokio::test]
async fn a_failed_or_read_only_delete_is_reported_and_can_be_repeated() {
    let (disk, keys) = new_keys();
    let (label, identity) = keys.create().await.unwrap();
    disk.set_read_only(true);
    assert!(same(&keys.load(&label).await.unwrap(), &identity));
    assert_eq!(keys.delete(&label).await, Err(StoreError::Failed));
    disk.set_read_only(false);
    for nth in [1, 2] {
        disk.fail_nth(nth, ErrorKind::Other);
        assert_eq!(keys.delete(&label).await, Err(StoreError::Failed));
    }
    assert_eq!(keys.delete(&label).await, Ok(()));
    assert_eq!(keys.load(&label).await.err(), Some(StoreError::Missing));
}

#[tokio::test]
async fn without_random_bytes_no_key_file_is_written() {
    let disk = made(Some("pw"));
    for random in [no_random as Random, no_nonce] {
        let keys = open(&disk, "pw").keys().with_random(random);
        let operations = disk.operations();
        assert_eq!(keys.create().await.err(), Some(StoreError::Failed));
        assert_eq!(disk.operations(), operations);
        assert!(disk.keys_empty().unwrap());
    }
}

#[tokio::test]
async fn the_lock_is_held_until_the_store_and_its_parts_are_gone() {
    let disk = made(Some("pw"));
    let store = open(&disk, "pw");
    let (one, two) = (store.keys(), store.keys());
    let held = |disk: &MemoryDisk| Store::unlock(disk.clone(), Some("pw")).err();
    drop(store);
    assert_eq!(held(&disk), Some(OpenError::InUse));
    drop(one);
    assert_eq!(held(&disk), Some(OpenError::InUse));
    drop(two);
    assert_eq!(held(&disk), None);
}

#[tokio::test]
async fn two_stores_at_once_keep_their_own_keys() {
    let (_, first) = new_keys();
    let (_, second) = new_keys();
    let (one, mine) = first.create().await.unwrap();
    let (two, theirs) = second.create().await.unwrap();
    assert!(same(&first.load(&one).await.unwrap(), &mine));
    assert!(same(&second.load(&two).await.unwrap(), &theirs));
    assert_eq!(first.load(&two).await.err(), Some(StoreError::Missing));
    assert_eq!(second.load(&one).await.err(), Some(StoreError::Missing));
}

#[tokio::test]
async fn nothing_secret_is_shown() {
    let disk = made(Some("pw"));
    let store = open(&disk, "pw");
    let keys = store.keys();
    assert_eq!(format!("{store:?}"), "Store { .. }");
    assert_eq!(format!("{keys:?}"), "FileKeys { .. }");
    for error in [StoreError::Missing, StoreError::Failed] {
        let shown = format!("{error:?} {error}");
        assert!(!shown.contains("addr-"), "{shown}");
    }
}

#[tokio::test]
async fn a_real_folder_keeps_keys_across_a_reopen() {
    let folder = TempFolder::new();
    let keys = Store::create(RealDisk::new(folder.state()), Some("pw"), CHEAP)
        .unwrap()
        .keys();
    let (label, identity) = keys.create().await.unwrap();
    drop(keys);

    let keys = Store::unlock(RealDisk::new(folder.state()), Some("pw"))
        .unwrap()
        .keys();
    assert!(same(&keys.load(&label).await.unwrap(), &identity));
    assert_eq!(keys.delete(&label).await, Ok(()));
    assert_eq!(keys.load(&label).await.err(), Some(StoreError::Missing));
}

#[tokio::test]
async fn a_repeated_delete_or_purge_makes_the_removal_durable() {
    for purge in [false, true] {
        let (disk, keys) = new_keys();
        let (label, _) = keys.create().await.unwrap();
        let remove = async || {
            if purge {
                keys.purge([&label])
            } else {
                keys.delete(&label).await
            }
        };
        // The folder sync after the removal.
        disk.fail_nth(2, ErrorKind::Other);
        assert_eq!(remove().await, Err(StoreError::Failed));
        assert_eq!(remove().await, Ok(()));
        let after = disk.crash(Unsynced::Lost, Entries::Lost);
        assert_eq!(file(&after, name(&label)), None, "purge {purge}");
    }
}

/// A disk on which `change` has returned `Unconfirmed`: one of its calls was made to fail,
/// whichever leaves it so.
fn unconfirmed(base: &MemoryDisk, change: impl Fn(&MemoryDisk) -> Option<OpenError>) -> MemoryDisk {
    let found = (1..64).find_map(|nth| {
        let disk = copy(base);
        disk.fail_nth(nth, ErrorKind::Other);
        (change(&disk) == Some(OpenError::Unconfirmed)).then_some(disk)
    });
    found.expect("a call that leaves the change unconfirmed")
}

#[tokio::test]
async fn keys_made_after_an_unconfirmed_change_survive_a_power_loss() {
    let created = unconfirmed(&MemoryDisk::new(), |disk| {
        Store::create(disk.clone(), Some("pw"), CHEAP).err()
    });
    let changed = unconfirmed(&made(Some("old")), |disk| {
        change_password(disk, Some("old"), Some("pw"), CHEAP).err()
    });
    for disk in [created, changed] {
        let keys = open(&disk, "pw").keys();
        let (label, identity) = keys.create().await.unwrap();
        for after in restarts(&disk) {
            let keys = open(&after, "pw").keys();
            assert!(same(&keys.load(&label).await.unwrap(), &identity));
        }
    }
}

#[tokio::test]
async fn one_key_removed_from_two_sides_at_once_is_no_error() {
    let folder = TempFolder::new();
    let store = Store::create(RealDisk::new(folder.state()), None, CHEAP).unwrap();
    let keys = store.keys();
    // As the owner deletes a key while the journal purges it.
    for _ in 0..64 {
        let (label, _) = keys.create().await.unwrap();
        let journal = store.keys();
        let removed = label.clone();
        let purge = tokio::task::spawn_blocking(move || journal.purge([&removed]));
        let (deleted, purged) = tokio::join!(keys.delete(&label), purge);
        assert_eq!(deleted, Ok(()));
        assert_eq!(purged.unwrap(), Ok(()));
        assert_eq!(keys.load(&label).await.err(), Some(StoreError::Missing));
    }
}
