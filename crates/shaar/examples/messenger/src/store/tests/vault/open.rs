//! What is over the vault: an opened store and its password changes, what each unlock writes,
//! the marker of a creation, and another holder in the middle of its work.

use std::sync::mpsc;
use std::time::Duration;

use super::{CHEAP, SNAPSHOT, copy, file, initialize, keys, made, opens, put};
use crate::store::Store;
use crate::store::disk::memory::{Call, MemoryDisk};
use crate::store::disk::{Disk, Name, Slot};
use crate::store::vault::{OpenError, State, change_password, create, inspect, unlock};

#[test]
fn a_new_store_has_its_journal_and_is_made_once() {
    let disk = MemoryDisk::new();
    let store = Store::create(disk.clone(), Some("pw"), CHEAP).unwrap();
    assert!(file(&disk, SNAPSHOT).is_some_and(|journal| !journal.is_empty()));
    assert_eq!(file(&disk, Name::Creating), None);
    assert_eq!(
        Store::unlock(disk.clone(), Some("pw")).unwrap_err(),
        OpenError::InUse
    );
    drop(store);
    assert_eq!(
        Store::create(disk.clone(), Some("pw"), CHEAP).unwrap_err(),
        OpenError::Exists
    );
    assert!(Store::unlock(disk, Some("pw")).is_ok());
}

#[test]
fn each_unlock_writes_the_vault_anew_and_the_same() {
    let disk = made(Some("pw"));
    let bytes = file(&disk, Name::Vault);
    let operations = disk.operations();
    drop(unlock(&disk, Some("pw")).unwrap());
    // Create, write, sync, rename, folder sync.
    assert_eq!(disk.operations(), operations + 5);
    assert_eq!(file(&disk, Name::Vault), bytes);
    assert_eq!(file(&disk, Name::VaultNew), None);

    // A marker that a creation could not remove goes with the next unlock.
    put(&disk, Name::Creating, b"");
    drop(unlock(&disk, Some("pw")).unwrap());
    assert_eq!(file(&disk, Name::Creating), None);
}

#[test]
fn an_open_store_changes_its_password_under_its_own_lock() {
    let disk = made(Some("old"));
    let original = keys(&copy(&disk), Some("old"));
    let store = Store::unlock(disk.clone(), Some("old")).unwrap();
    assert_eq!(
        change_password(&disk, Some("old"), Some("new"), CHEAP),
        Err(OpenError::InUse)
    );
    assert_eq!(
        store.change_password(Some("bad"), Some("new"), CHEAP),
        Err(OpenError::WrongPassword)
    );
    assert_eq!(
        store.change_password(Some("old"), Some(""), CHEAP),
        Err(OpenError::EmptyPassword)
    );
    store
        .change_password(Some("old"), Some("new"), CHEAP)
        .unwrap();
    assert_eq!(
        unlock(&disk, Some("new")).unwrap_err(),
        OpenError::InUse,
        "the lock stays held"
    );
    drop(store);
    assert!(!opens(&disk, Some("old")));
    assert_eq!(keys(&disk, Some("new")), original);
}

#[test]
fn a_second_change_waits_until_the_first_has_renamed() {
    let disk = made(Some("old"));
    let store = Store::unlock(disk.clone(), Some("old")).unwrap();
    let (reached, parked) = mpsc::channel();
    let (release, wait) = mpsc::channel::<()>();
    disk.before(Call::Rename, move || {
        reached.send(()).unwrap();
        // An error means that the test is over.
        let _ = wait.recv();
    });
    let shared = &store;
    let done = std::thread::scope(move |scope| {
        let first = scope.spawn(move || shared.change_password(Some("old"), Some("one"), CHEAP));
        parked
            .recv_timeout(Duration::from_secs(60))
            .expect("the first change reaches its rename");
        // It is between its write of `vault.new` and its rename, and holds the guard.
        assert!(shared.opened.changing.try_lock().is_err());
        let second = scope.spawn(move || shared.change_password(Some("old"), Some("two"), CHEAP));
        release.send(()).unwrap();
        [first, second].map(|change| change.join().unwrap())
    });
    assert_eq!(done, [Ok(()), Err(OpenError::WrongPassword)]);
    drop(store);
    assert!(opens(&disk, Some("one")));
    assert!(!opens(&disk, Some("two")));
}

#[test]
fn a_store_does_not_rewrite_a_vault_that_is_not_its_own() {
    let disk = made(Some("pw"));
    let store = Store::unlock(disk.clone(), Some("pw")).unwrap();
    // The folder was given another store's vault meanwhile.
    let other = file(&made(Some("pw")), Name::Vault).unwrap();
    put(&disk, Name::Vault, &other);
    assert_eq!(
        store.change_password(Some("pw"), Some("new"), CHEAP),
        Err(OpenError::Damaged)
    );
    assert_eq!(file(&disk, Name::Vault), Some(other));
}

#[test]
fn journals_without_a_vault_are_damage_unless_their_creation_is_unfinished() {
    for slot in [Slot::A, Slot::B] {
        let disk = MemoryDisk::new();
        put(&disk, Name::Slot(slot), b"journal");
        // What a password change left, of a store whose vault is lost.
        put(&disk, Name::VaultNew, b"left over");
        let operations = disk.operations();
        assert_eq!(inspect(&disk), Err(OpenError::Damaged));
        let over = create(&disk, Some("pw"), CHEAP, |_| initialize(&disk));
        assert_eq!(over.unwrap_err(), OpenError::Damaged);
        assert_eq!(unlock(&disk, None).unwrap_err(), OpenError::Damaged);
        assert_eq!(disk.operations(), operations);
        assert_eq!(file(&disk, Name::Slot(slot)), Some(b"journal".to_vec()));

        put(&disk, Name::Creating, b"");
        assert_eq!(inspect(&disk), Ok(State::Absent));
        drop(create(&disk, Some("pw"), CHEAP, |_| initialize(&disk)).unwrap());
        assert_eq!(file(&disk, SNAPSHOT), Some(b"snapshot".to_vec()));
        assert_eq!(file(&disk, Name::Slot(Slot::B)), None);
    }
}

#[test]
fn a_store_that_another_holder_finishes_meanwhile_is_not_called_damaged() {
    let vault = file(&made(Some("pw")), Name::Vault).unwrap();
    let disk = MemoryDisk::new();
    put(&disk, Name::Creating, b"");
    put(&disk, SNAPSHOT, b"snapshot");
    // Between the look for the vault and the look for the marker the holder publishes the
    // vault and removes the marker.
    let holder = disk.clone();
    disk.before(Call::Open(SNAPSHOT), move || {
        put(&holder, Name::Vault, &vault);
        holder.remove(Name::Creating).unwrap();
    });
    assert_eq!(inspect(&disk), Ok(State::NeedsPassword));
}
