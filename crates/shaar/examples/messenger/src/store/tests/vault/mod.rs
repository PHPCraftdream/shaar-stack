//! The vault: its modes and password changes, damage, hostile cost and versions. The
//! derivation cost is the lowest the bounds allow.

mod stops;

use shaar::identity::KeyCost;

use crate::store::Store;
use crate::store::disk::memory::{Entries, MemoryDisk, Unsynced};
use crate::store::disk::tests::TempFolder;
use crate::store::disk::{Disk, KeyName, Name, RealDisk, Slot};
use crate::store::seal::{self, NoRandom, Random};
use crate::store::vault::{
    OpenError, State, change_password, change_password_with, create, create_with, inspect, unlock,
};

pub(super) const CHEAP: KeyCost = KeyCost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};
const SNAPSHOT: Name = Name::Slot(Slot::A);

/// A store on a new fake disk, not locked.
pub(super) fn made(password: Option<&str>) -> MemoryDisk {
    let disk = MemoryDisk::new();
    create(&disk, password, CHEAP, |_| Ok(())).unwrap();
    disk
}

/// The same files on a disk of its own.
pub(super) fn copy(disk: &MemoryDisk) -> MemoryDisk {
    disk.crash(Unsynced::Applied, Entries::Kept)
}

/// Every disk a restart after a stop can find.
pub(super) fn restarts(disk: &MemoryDisk) -> Vec<MemoryDisk> {
    let unsynced = [
        Unsynced::Lost,
        Unsynced::Prefix(1),
        Unsynced::Prefix(60),
        Unsynced::Zeroed,
        Unsynced::ZeroHead(1),
        Unsynced::ZeroHead(60),
        Unsynced::Applied,
    ];
    let found = unsynced.into_iter().flat_map(|data| {
        disk.entry_choices()
            .map(move |entries| disk.crash(data, entries))
    });
    found.collect()
}

pub(super) fn file(disk: &MemoryDisk, name: Name) -> Option<Vec<u8>> {
    let mut buf = [0; 256];
    let length = disk.read_into(name, &mut buf).unwrap()?;
    Some(buf[..length].to_vec())
}

pub(super) fn put(disk: &MemoryDisk, name: Name, bytes: &[u8]) {
    disk.remove_if_present(name).unwrap();
    disk.write_new(name, bytes).unwrap();
}

fn opens(disk: &MemoryDisk, password: Option<&str>) -> bool {
    unlock(&copy(disk), password).is_ok()
}

/// The vault id and the two keys of an opened store.
fn keys(disk: &MemoryDisk, password: Option<&str>) -> ([u8; 16], [u8; 32], [u8; 32]) {
    let opened = unlock(disk, password).unwrap();
    (opened.vault_id, *opened.keys_key, *opened.journal_key)
}

/// What a new store writes before its vault is published.
fn initialize(disk: &MemoryDisk) -> Result<(), OpenError> {
    disk.remove_if_present(SNAPSHOT)?;
    disk.write_new(SNAPSHOT, b"snapshot")?;
    Ok(())
}

pub(super) fn no_random(_: &mut [u8]) -> Result<(), NoRandom> {
    Err(NoRandom)
}

/// Fails only where a nonce of 24 bytes is drawn.
pub(super) fn no_nonce(bytes: &mut [u8]) -> Result<(), NoRandom> {
    if bytes.len() == 24 {
        Err(NoRandom)
    } else {
        seal::os_random(bytes)
    }
}

#[test]
fn a_store_opens_with_its_password_to_the_same_keys() {
    let disk = MemoryDisk::new();
    assert_eq!(inspect(&disk), Ok(State::Absent));
    let opened = create(&disk, Some("correct horse"), CHEAP, |_| Ok(())).unwrap();
    let (id, keys_key, journal_key) = (opened.vault_id, *opened.keys_key, *opened.journal_key);
    assert_ne!(keys_key, journal_key);
    assert_eq!(format!("{opened:?}"), "Unlocked { .. }");
    drop(opened);
    assert_eq!(inspect(&disk), Ok(State::NeedsPassword));
    assert_eq!(
        keys(&disk, Some("correct horse")),
        (id, keys_key, journal_key)
    );

    let bytes = file(&disk, Name::Vault).unwrap();
    assert_eq!(bytes.len(), 123);
    assert_eq!(&bytes[..10], b"SHAARMVT\x01\x01");
    assert_eq!(&bytes[10..19], [0, 0, 0, 8, 0, 0, 0, 1, 1]);
    assert_eq!(&bytes[19..35], id);
    assert!(
        !bytes
            .windows(32)
            .any(|window| window == keys_key || window == journal_key)
    );
    assert_eq!(file(&disk, Name::VaultNew), None);

    let other = file(&made(Some("correct horse")), Name::Vault).unwrap();
    assert_ne!(bytes[19..35], other[19..35], "vault id");
    assert_ne!(bytes[35..51], other[35..51], "salt");
    assert_ne!(bytes[51..75], other[51..75], "nonce");
    assert_ne!(bytes[75..107], other[75..107], "sealed master key");
}

#[test]
fn a_wrong_or_missing_password_touches_nothing() {
    let disk = made(Some("right"));
    put(&disk, Name::VaultNew, b"left over");
    let before = file(&disk, Name::Vault);
    let operations = disk.operations();
    for (wrong, refused) in [
        (None, OpenError::PasswordNeeded),
        (Some(""), OpenError::WrongPassword),
        (Some("Right"), OpenError::WrongPassword),
        (Some("right "), OpenError::WrongPassword),
    ] {
        assert_eq!(unlock(&disk, wrong).unwrap_err(), refused);
        assert_eq!(
            change_password(&disk, wrong, Some("new"), CHEAP),
            Err(refused)
        );
    }
    assert_eq!(disk.operations(), operations);
    assert_eq!(file(&disk, Name::Vault), before);
}

#[test]
fn every_changed_byte_is_refused_and_nothing_is_touched() {
    for password in [Some("pw"), None] {
        let disk = made(password);
        let good = file(&disk, Name::Vault).unwrap();
        for index in 0..good.len() {
            let mut bad = good.clone();
            // The low bit of byte 11 would ask for a real derivation of 64 MiB; the high one
            // is out of bounds.
            bad[index] ^= if index == 11 { 0x80 } else { 0x01 };
            let broken = copy(&disk);
            put(&broken, Name::Vault, &bad);
            let operations = broken.operations();
            let error = unlock(&broken, password).unwrap_err();
            assert!(
                matches!(error, OpenError::Damaged | OpenError::WrongPassword),
                "byte {index}: {error:?}"
            );
            assert_eq!(broken.operations(), operations, "byte {index}");
            assert_eq!(file(&broken, Name::Vault), Some(bad));
        }
    }
}

#[test]
fn a_hostile_cost_is_refused_before_any_derivation() {
    let disk = made(Some("pw"));
    let good = file(&disk, Name::Vault).unwrap();
    // A derivation at the first of these would not return; a derived key that is wrong
    // would be `WrongPassword`.
    for (memory, passes, lanes) in [
        (u32::MAX, 1, 1),
        (256 * 1024 + 1, 1, 1),
        (8, u32::MAX, 1),
        (8, 11, 1),
        (8, 0, 1),
        (8, 1, 0),
        (8, 1, 5),
        (15, 1, 2),
    ] {
        let mut bad = good.clone();
        bad[10..14].copy_from_slice(&u32::to_be_bytes(memory));
        bad[14..18].copy_from_slice(&u32::to_be_bytes(passes));
        bad[18] = lanes;
        put(&disk, Name::Vault, &bad);
        assert_eq!(inspect(&disk), Err(OpenError::Damaged));
        assert_eq!(unlock(&disk, Some("pw")).unwrap_err(), OpenError::Damaged);
        assert_eq!(
            change_password(&disk, Some("pw"), Some("new"), CHEAP),
            Err(OpenError::Damaged)
        );
    }
}

#[test]
fn a_cost_out_of_bounds_is_not_written() {
    let hostile = KeyCost {
        memory_kib: u32::MAX,
        ..CHEAP
    };
    let empty = MemoryDisk::new();
    let refused = create(&empty, Some("pw"), hostile, |_| Ok(()));
    assert_eq!(refused.unwrap_err(), OpenError::BadCost);
    assert_eq!(empty.operations(), 0);
    let disk = made(Some("pw"));
    assert_eq!(
        change_password(&disk, Some("pw"), Some("new"), hostile),
        Err(OpenError::BadCost)
    );
    assert!(opens(&disk, Some("pw")));
}

#[test]
fn a_foreign_or_newer_vault_is_left_alone() {
    let good = file(&made(Some("pw")), Name::Vault).unwrap();
    let with = |index: usize, value: u8| {
        let mut bytes = good.clone();
        bytes[index] = value;
        bytes
    };
    let mut longer = good.clone();
    longer.push(0);
    let cases = [
        (Vec::new(), OpenError::Damaged),
        (b"SHAAR".to_vec(), OpenError::Damaged),
        (good[..122].to_vec(), OpenError::Damaged),
        (longer, OpenError::Damaged),
        (with(0, b's'), OpenError::Damaged),
        (with(8, 0), OpenError::Damaged),
        (with(9, 0), OpenError::Damaged),
        (with(9, 3), OpenError::Damaged),
        (with(8, 2), OpenError::Newer),
        (b"SHAARMVT\xff".to_vec(), OpenError::Newer),
    ];
    for (bytes, expected) in cases {
        let disk = MemoryDisk::new();
        put(&disk, Name::Vault, &bytes);
        put(&disk, Name::VaultNew, b"left over");
        let operations = disk.operations();
        assert_eq!(inspect(&disk), Err(expected));
        assert_eq!(unlock(&disk, Some("pw")).unwrap_err(), expected);
        let refused = create(&disk, Some("pw"), CHEAP, |_| Ok(()));
        assert_eq!(refused.unwrap_err(), expected);
        assert_eq!(
            change_password(&disk, Some("pw"), None, CHEAP),
            Err(expected)
        );
        assert_eq!(disk.operations(), operations);
        assert_eq!(file(&disk, Name::Vault), Some(bytes));
    }
}

#[test]
fn a_store_without_a_password_is_a_mode_of_its_own() {
    let disk = made(None);
    assert_eq!(inspect(&disk), Ok(State::Open));
    assert_eq!(keys(&disk, None), keys(&disk, None));
    assert_eq!(
        unlock(&disk, Some("pw")).unwrap_err(),
        OpenError::NoPassword
    );
    let bytes = file(&disk, Name::Vault).unwrap();
    assert_eq!(bytes[9], 2);
    assert_eq!(&bytes[10..19], [0; 9]);
    assert_eq!(&bytes[35..75], [0; 40]);
}

#[test]
fn an_empty_password_is_not_the_mode_without_one() {
    let empty = MemoryDisk::new();
    let refused = create(&empty, Some(""), CHEAP, |_| Ok(()));
    assert_eq!(refused.unwrap_err(), OpenError::EmptyPassword);
    assert_eq!(empty.operations(), 0);
    let disk = made(Some("pw"));
    assert_eq!(
        change_password(&disk, Some("pw"), Some(""), CHEAP),
        Err(OpenError::EmptyPassword)
    );
}

#[test]
fn password_changes_keep_the_master_key() {
    let disk = made(Some("first"));
    let original = keys(&disk, Some("first"));
    let before = file(&disk, Name::Vault).unwrap();

    change_password(&disk, Some("first"), Some("second"), CHEAP).unwrap();
    assert_eq!(keys(&disk, Some("second")), original);
    assert!(!opens(&disk, Some("first")));
    let after = file(&disk, Name::Vault).unwrap();
    assert_eq!(before[19..35], after[19..35], "vault id");
    assert_ne!(before[35..51], after[35..51], "salt");
    assert_ne!(before[51..75], after[51..75], "nonce");

    let dearer = KeyCost {
        memory_kib: 16,
        ..CHEAP
    };
    change_password(&disk, Some("second"), Some("third"), dearer).unwrap();
    assert_eq!(file(&disk, Name::Vault).unwrap()[10..14], [0, 0, 0, 16]);
    assert_eq!(keys(&disk, Some("third")), original);
    assert!(!opens(&disk, Some("second")));

    change_password(&disk, Some("third"), None, CHEAP).unwrap();
    assert_eq!(inspect(&disk), Ok(State::Open));
    assert_eq!(keys(&disk, None), original);
    assert!(!opens(&disk, Some("third")));

    change_password(&disk, None, Some("fourth"), CHEAP).unwrap();
    assert_eq!(inspect(&disk), Ok(State::NeedsPassword));
    assert_eq!(keys(&disk, Some("fourth")), original);
    assert!(!opens(&disk, None));
    assert_eq!(file(&disk, Name::VaultNew), None);
}

#[test]
fn an_open_store_changes_its_password_under_its_own_lock() {
    let disk = made(Some("old"));
    let original = keys(&copy(&disk), Some("old"));
    let store = Store::new(disk.clone(), unlock(&disk, Some("old")).unwrap());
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
fn two_changes_of_one_open_store_run_one_after_the_other() {
    let disk = made(Some("old"));
    let store = Store::new(disk.clone(), unlock(&disk, Some("old")).unwrap());
    let shared = &store;
    let done = std::thread::scope(|scope| {
        let changes = ["one", "two"]
            .map(|new| scope.spawn(move || shared.change_password(Some("old"), Some(new), CHEAP)));
        changes.map(|change| change.join().unwrap())
    });
    // Whichever runs second no longer knows the password.
    let winner = if done[0].is_ok() { 0 } else { 1 };
    assert_eq!(done[winner], Ok(()));
    assert_eq!(done[1 - winner], Err(OpenError::WrongPassword));
    drop(store);
    assert!(opens(&disk, Some(["one", "two"][winner])));
    assert!(!opens(&disk, Some(["two", "one"][winner])));
    assert!(!opens(&disk, Some("old")));
}

#[test]
fn a_store_does_not_rewrite_the_vault_of_another() {
    let disk = made(Some("pw"));
    let other = made(Some("pw"));
    let store = Store::new(other.clone(), unlock(&disk, Some("pw")).unwrap());
    let before = file(&other, Name::Vault);
    assert_eq!(
        store.change_password(Some("pw"), Some("new"), CHEAP),
        Err(OpenError::Damaged)
    );
    assert_eq!(file(&other, Name::Vault), before);
}

#[test]
fn a_stale_vault_new_goes_once_the_vault_has_opened() {
    let disk = made(Some("pw"));
    put(&disk, Name::VaultNew, b"left over");
    drop(unlock(&disk, Some("pw")).unwrap());
    assert_eq!(file(&disk, Name::VaultNew), None);

    put(&disk, Name::VaultNew, b"left over");
    change_password(&disk, Some("pw"), Some("new"), CHEAP).unwrap();
    assert_eq!(file(&disk, Name::VaultNew), None);

    let stopped = MemoryDisk::new();
    put(&stopped, Name::VaultNew, b"left over");
    assert_eq!(inspect(&stopped), Ok(State::Absent));
    drop(create(&stopped, Some("pw"), CHEAP, |_| Ok(())).unwrap());
    assert!(opens(&stopped, Some("pw")));
}

#[test]
fn a_store_is_made_once_and_never_over_keys() {
    let disk = made(Some("pw"));
    let again = create(&disk, Some("other"), CHEAP, |_| Ok(()));
    assert_eq!(again.unwrap_err(), OpenError::Exists);
    assert!(opens(&disk, Some("pw")));

    let lost = MemoryDisk::new();
    put(&lost, Name::Key(KeyName::new([1; 16])), b"sealed key");
    let operations = lost.operations();
    assert_eq!(inspect(&lost), Err(OpenError::Damaged));
    let over = create(&lost, Some("pw"), CHEAP, |_| Ok(()));
    assert_eq!(over.unwrap_err(), OpenError::Damaged);
    assert_eq!(lost.operations(), operations);

    let empty = MemoryDisk::new();
    assert_eq!(unlock(&empty, None).unwrap_err(), OpenError::Absent);
    assert_eq!(
        change_password(&empty, None, Some("pw"), CHEAP),
        Err(OpenError::Absent)
    );
    assert_eq!(empty.operations(), 0);
}

#[test]
fn journals_that_lost_their_vault_are_damage_and_are_kept() {
    for slot in [Slot::A, Slot::B] {
        let disk = MemoryDisk::new();
        put(&disk, Name::Slot(slot), b"journal");
        let operations = disk.operations();
        assert_eq!(inspect(&disk), Err(OpenError::Damaged));
        let over = create(&disk, Some("pw"), CHEAP, |_| initialize(&disk));
        assert_eq!(over.unwrap_err(), OpenError::Damaged);
        assert_eq!(unlock(&disk, None).unwrap_err(), OpenError::Damaged);
        assert_eq!(disk.operations(), operations);
        assert_eq!(file(&disk, Name::Slot(slot)), Some(b"journal".to_vec()));

        // With `vault.new` they are those of an unfinished creation.
        put(&disk, Name::VaultNew, b"unfinished");
        assert_eq!(inspect(&disk), Ok(State::Absent));
        drop(create(&disk, Some("pw"), CHEAP, |_| initialize(&disk)).unwrap());
        assert_eq!(file(&disk, SNAPSHOT), Some(b"snapshot".to_vec()));
        assert_eq!(file(&disk, Name::Slot(Slot::B)), None);
    }
}

#[test]
fn a_store_has_one_holder() {
    let disk = made(Some("pw"));
    let held = unlock(&disk, Some("pw")).unwrap();
    assert_eq!(unlock(&disk, Some("pw")).unwrap_err(), OpenError::InUse);
    let over = create(&disk, Some("pw"), CHEAP, |_| Ok(()));
    assert_eq!(over.unwrap_err(), OpenError::InUse);
    assert_eq!(
        change_password(&disk, Some("pw"), None, CHEAP),
        Err(OpenError::InUse)
    );
    assert_eq!(inspect(&disk), Ok(State::NeedsPassword));
    drop(held);
    assert!(unlock(&disk, Some("pw")).is_ok());
}

#[test]
fn a_new_store_shows_its_keys_to_initialization_before_it_is_published() {
    let disk = MemoryDisk::new();
    let mut seen = None;
    let opened = create(&disk, Some("pw"), CHEAP, |opened| {
        assert_eq!(file(&disk, Name::Vault), None);
        seen = Some((opened.vault_id, *opened.keys_key, *opened.journal_key));
        Ok(())
    });
    drop(opened.unwrap());
    assert_eq!(seen, Some(keys(&disk, Some("pw"))));

    let failed = MemoryDisk::new();
    let refused = create(&failed, Some("pw"), CHEAP, |_| {
        initialize(&failed)?;
        Err(OpenError::Io)
    });
    assert_eq!(refused.unwrap_err(), OpenError::Io);
    for name in [Name::Vault, Name::VaultNew, SNAPSHOT] {
        assert_eq!(file(&failed, name), None);
    }
    assert!(create(&failed, Some("pw"), CHEAP, |_| Ok(())).is_ok());
}

#[test]
fn without_random_bytes_nothing_is_written() {
    for random in [no_random as Random, no_nonce] {
        let empty = MemoryDisk::new();
        let refused = create_with(&empty, Some("pw"), CHEAP, random, |_| Ok(()));
        assert_eq!(refused.unwrap_err(), OpenError::NoRandom);
        assert_eq!(empty.operations(), 0);

        let disk = made(Some("old"));
        let operations = disk.operations();
        assert_eq!(
            change_password_with(&disk, Some("old"), Some("new"), CHEAP, random),
            Err(OpenError::NoRandom)
        );
        assert_eq!(disk.operations(), operations);
        assert!(opens(&disk, Some("old")));
    }
}

#[test]
fn a_read_only_folder_is_told_at_the_unlock() {
    let disk = made(Some("pw"));
    disk.set_read_only(true);
    assert_eq!(inspect(&disk), Ok(State::NeedsPassword));
    assert_eq!(
        unlock(&disk, Some("pw")).unwrap_err(),
        OpenError::Unwritable
    );
    assert_eq!(
        change_password(&disk, Some("pw"), None, CHEAP),
        Err(OpenError::Unwritable)
    );
    let empty = MemoryDisk::new();
    empty.set_read_only(true);
    let refused = create(&empty, None, CHEAP, |_| Ok(()));
    assert_eq!(refused.unwrap_err(), OpenError::Unwritable);
}

#[test]
fn a_real_folder_takes_a_store_and_a_password_change() {
    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    assert_eq!(inspect(&disk), Ok(State::Absent));
    assert_eq!(unlock(&disk, Some("old")).unwrap_err(), OpenError::Absent);
    assert!(!folder.state().exists());

    let opened = create(&disk, Some("old"), CHEAP, |_| Ok(())).unwrap();
    let keys_key = *opened.keys_key;
    assert_eq!(unlock(&disk, Some("old")).unwrap_err(), OpenError::InUse);
    drop(opened);
    change_password(&disk, Some("old"), Some("new"), CHEAP).unwrap();
    assert_eq!(*unlock(&disk, Some("new")).unwrap().keys_key, keys_key);
    assert_eq!(
        unlock(&disk, Some("old")).unwrap_err(),
        OpenError::WrongPassword
    );
}

#[cfg(unix)]
#[test]
fn a_real_vault_that_is_unreadable_or_open_to_others_is_named_so() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    drop(create(&disk, Some("pw"), CHEAP, |_| Ok(())).unwrap());
    let vault = folder.state().join("vault");
    let set = |mode| fs::set_permissions(&vault, fs::Permissions::from_mode(mode)).unwrap();

    set(0o000);
    // The superuser reads it anyway.
    if fs::File::open(&vault).is_err() {
        assert_eq!(inspect(&disk), Err(OpenError::Unreadable));
    }
    set(0o640);
    assert_eq!(inspect(&disk), Err(OpenError::Insecure));
    assert_eq!(unlock(&disk, Some("pw")).unwrap_err(), OpenError::Insecure);
    set(0o600);
    assert_eq!(inspect(&disk), Ok(State::NeedsPassword));
}

#[test]
fn a_sealing_takes_a_fresh_nonce_and_opens_only_unchanged() {
    let key = [7; 32];
    let mut first = *b"secret";
    let (nonce, tag) = seal::seal(&key, seal::os_random, b"header", &mut first).unwrap();
    let mut second = *b"secret";
    let (other, _) = seal::seal(&key, seal::os_random, b"header", &mut second).unwrap();
    assert_ne!(nonce, other);
    assert_ne!(first, second);

    let mut plain = first;
    assert!(seal::open(&key, &nonce, b"header", &mut plain, &tag));
    assert_eq!(&plain, b"secret");
    for (key, aad) in [([8; 32], b"header"), (key, b"Header")] {
        let mut buf = first;
        assert!(!seal::open(&key, &nonce, aad, &mut buf, &tag));
    }

    let mut untouched = *b"secret";
    let refused = seal::seal(&key, no_random, b"header", &mut untouched);
    assert_eq!(refused, Err(NoRandom));
    assert_eq!(&untouched, b"secret");
}

#[test]
fn a_subkey_is_of_one_master_key_salt_and_purpose() {
    let key = |master: u8, salt: &[u8], purpose| *seal::subkey(&[master; 32], salt, purpose);
    assert_eq!(key(1, b"a", "x"), key(1, b"a", "x"));
    assert_ne!(key(1, b"a", "x"), key(2, b"a", "x"));
    assert_ne!(key(1, b"a", "x"), key(1, b"b", "x"));
    assert_ne!(key(1, b"a", "x"), key(1, b"a", "y"));
    assert!(seal::password_key("pw", &[0; 16], KeyCost { passes: 0, ..CHEAP }).is_none());
}
