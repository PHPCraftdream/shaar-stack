//! Every stop and every failed call while a store is made or its password changes.

use std::io::ErrorKind;

use super::{CHEAP, SNAPSHOT, copy, file, initialize, keys, made, opens, put, restarts};
use crate::store::disk::memory::{Entries, MemoryDisk, Unsynced};
use crate::store::disk::{Name, Slot};
use crate::store::vault::{OpenError, State, change_password, create, inspect};

/// The changing calls of one successful creation on a disk like `before`.
fn calls_to_create(before: &MemoryDisk) -> u64 {
    let disk = copy(before);
    create(&disk, Some("pw"), CHEAP, |_| initialize(&disk)).unwrap();
    disk.operations()
}

/// After a stop or a failed creation: the store is whole, or it can be made.
fn assert_whole_or_absent(disk: &MemoryDisk) {
    match inspect(disk) {
        Ok(State::Absent) => {
            create(disk, Some("pw"), CHEAP, |_| initialize(disk)).unwrap();
        }
        Ok(State::NeedsPassword) => {}
        other => panic!("{other:?}"),
    }
    assert!(opens(disk, Some("pw")));
    assert_eq!(file(disk, SNAPSHOT), Some(b"snapshot".to_vec()));
}

/// What an earlier creation left when it stopped before its vault was published.
fn unfinished() -> MemoryDisk {
    let disk = MemoryDisk::new();
    put(&disk, Name::VaultNew, b"unfinished");
    put(&disk, SNAPSHOT, b"old");
    put(&disk, Name::Slot(Slot::B), b"old");
    copy(&disk)
}

#[test]
fn a_stop_while_a_store_is_made_leaves_it_whole_or_absent() {
    for before in [MemoryDisk::new(), unfinished()] {
        let calls = calls_to_create(&before);
        for stop in 0..=calls {
            let disk = copy(&before);
            disk.stop_after(stop);
            let result = create(&disk, Some("pw"), CHEAP, |_| initialize(&disk));
            assert_eq!(result.is_ok(), stop == calls, "stop {stop}");
            for after in restarts(&disk) {
                assert_whole_or_absent(&after);
            }
        }
    }
}

#[test]
fn a_failed_call_while_a_store_is_made_is_reported() {
    let calls = calls_to_create(&MemoryDisk::new());
    for nth in 1..=calls {
        let disk = MemoryDisk::new();
        disk.fail_nth(nth, ErrorKind::StorageFull);
        let result = create(&disk, Some("pw"), CHEAP, |_| initialize(&disk));
        // Only the last call, the folder sync, comes after the rename.
        let expected = if nth == calls {
            OpenError::Unconfirmed
        } else {
            OpenError::Io
        };
        assert_eq!(result.unwrap_err(), expected, "call {nth}");
        assert_eq!(file(&disk, Name::VaultNew), None);
        assert_eq!(file(&disk, Name::Vault).is_some(), nth == calls);
        for after in restarts(&disk) {
            assert_whole_or_absent(&after);
        }
        assert_whole_or_absent(&disk);
    }
}

/// The changing calls of one password change of `base`.
fn calls_to_change(base: &MemoryDisk) -> u64 {
    let disk = copy(base);
    change_password(&disk, Some("old"), Some("new"), CHEAP).unwrap();
    disk.operations()
}

#[test]
fn after_a_stop_in_a_password_change_exactly_one_password_opens() {
    let base = made(Some("old"));
    let original = keys(&copy(&base), Some("old"));
    let calls = calls_to_change(&base);
    for stop in 0..=calls {
        let disk = copy(&base);
        disk.stop_after(stop);
        let finished = change_password(&disk, Some("old"), Some("new"), CHEAP).is_ok();
        assert_eq!(finished, stop == calls, "stop {stop}");
        for after in restarts(&disk) {
            let new = opens(&after, Some("new"));
            assert_ne!(opens(&after, Some("old")), new, "stop {stop}");
            assert!(new || !finished);
            let password = if new { "new" } else { "old" };
            assert_eq!(keys(&after, Some(password)), original);
        }
    }
}

#[test]
fn a_failed_call_in_a_password_change_is_reported_and_one_password_opens() {
    let base = made(Some("old"));
    let calls = calls_to_change(&base);
    for nth in 1..=calls {
        let disk = copy(&base);
        disk.fail_nth(nth, ErrorKind::StorageFull);
        let changed = nth == calls;
        let expected = if changed {
            OpenError::Unconfirmed
        } else {
            OpenError::Io
        };
        assert_eq!(
            change_password(&disk, Some("old"), Some("new"), CHEAP),
            Err(expected),
            "call {nth}"
        );
        assert_eq!(opens(&disk, Some("new")), changed, "call {nth}");
        assert_eq!(opens(&disk, Some("old")), !changed, "call {nth}");
        assert_eq!(file(&disk, Name::VaultNew), None);
        // What was not confirmed, a power loss undoes.
        let lost = disk.crash(Unsynced::Lost, Entries::Lost);
        assert!(opens(&lost, Some("old")), "call {nth}");
    }
}
