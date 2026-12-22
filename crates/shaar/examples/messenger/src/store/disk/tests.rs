//! One contract over the fake and the real disk, the fake's crash model, and what only the
//! real folder has.

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use super::is_insecure;
use super::memory::{Entries, MemoryDisk, Unsynced};
use super::{Dir, Disk, DiskFile, KeyName, LockError, Name, RealDisk, Slot};

/// A folder of one test, removed with everything in it.
pub(in crate::store) struct TempFolder(PathBuf);

impl TempFolder {
    pub(in crate::store) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "shaar-messenger-store-{}-{number}",
            std::process::id()
        ));
        // Left over only if an earlier process with this id was killed.
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("a new temporary folder");
        Self(path)
    }

    /// The state folder inside, not made yet.
    pub(in crate::store) fn state(&self) -> PathBuf {
        self.0.join("state")
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key() -> Name {
    Name::Key(KeyName::new([7; 16]))
}

fn content<D: Disk>(disk: &D, name: Name) -> Option<Vec<u8>> {
    let mut buf = [0; 64];
    let length = disk.read_into(name, &mut buf).unwrap()?;
    Some(buf[..length].to_vec())
}

fn kind<T>(result: std::io::Result<T>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

/// `other` is a second handle on the same storage.
fn contract<D: Disk>(disk: &D, other: &D) {
    let lock = disk.lock().expect("the first lock");
    assert_eq!(other.lock().err(), Some(LockError::InUse));
    assert_eq!(disk.lock().err(), Some(LockError::InUse));

    assert_eq!(content(disk, Name::Vault), None);
    assert_eq!(kind(disk.open(Name::Vault)), Some(ErrorKind::NotFound));
    assert_eq!(
        kind(disk.open_write(Name::Vault)),
        Some(ErrorKind::NotFound)
    );
    assert_eq!(kind(disk.remove(Name::Vault)), Some(ErrorKind::NotFound));
    disk.remove_if_present(Name::Vault).unwrap();
    assert_eq!(
        kind(disk.rename(Name::VaultNew, Name::Vault)),
        Some(ErrorKind::NotFound)
    );

    let slot = Name::Slot(Slot::A);
    let mut file = disk.create_new(slot).unwrap();
    assert_eq!(kind(disk.create_new(slot)), Some(ErrorKind::AlreadyExists));
    assert_eq!(file.size().unwrap(), 0);
    file.write_at(0, b"abcdef").unwrap();
    file.write_at(8, b"gh").unwrap();
    assert_eq!(file.size().unwrap(), 10);
    let mut buf = [1; 16];
    let read = file.read_at(4, &mut buf).unwrap();
    assert_eq!(&buf[..read], b"ef\0\0gh");
    assert_eq!(file.read_at(10, &mut buf).unwrap(), 0);
    assert_eq!(file.read_at(99, &mut buf).unwrap(), 0);
    file.set_len(3).unwrap();
    assert_eq!(content(disk, slot).unwrap(), b"abc");
    file.set_len(5).unwrap();
    file.sync().unwrap();
    assert_eq!(content(disk, slot).unwrap(), b"abc\0\0");
    drop(file);

    let mut reader = disk.open(slot).unwrap();
    assert_eq!(kind(reader.sync()), Some(ErrorKind::PermissionDenied));
    drop(reader);
    assert!(disk.exists(slot).unwrap());
    assert!(!disk.exists(Name::Vault).unwrap());

    let mut short = [0; 2];
    assert_eq!(disk.read_into(slot, &mut short).unwrap(), Some(2));
    assert_eq!(&short, b"ab");

    disk.write_new(Name::Vault, b"old").unwrap();
    assert_eq!(
        kind(disk.write_new(Name::Vault, b"other")),
        Some(ErrorKind::AlreadyExists)
    );
    assert_eq!(content(disk, Name::Vault).unwrap(), b"old");
    disk.write_new(Name::VaultNew, b"newer").unwrap();
    disk.rename(Name::VaultNew, Name::Vault).unwrap();
    assert_eq!(content(disk, Name::Vault).unwrap(), b"newer");
    assert_eq!(content(disk, Name::VaultNew), None);

    assert!(disk.keys_empty().unwrap());
    disk.write_new(key(), b"key").unwrap();
    disk.sync_dir(Dir::Keys).unwrap();
    disk.sync_dir(Dir::Root).unwrap();
    assert!(!disk.keys_empty().unwrap());
    assert_eq!(content(disk, key()).unwrap(), b"key");
    disk.remove(key()).unwrap();
    assert!(disk.keys_empty().unwrap());
    assert_eq!(content(disk, key()), None);

    drop(lock);
    let again = other.lock().expect("the lock is free again");
    assert_eq!(content(other, Name::Vault).unwrap(), b"newer");
    drop(again);
}

#[test]
fn the_fake_disk_meets_the_contract() {
    let disk = MemoryDisk::new();
    contract(&disk, &disk.clone());
}

#[test]
fn the_real_disk_meets_the_contract() {
    let folder = TempFolder::new();
    contract(
        &RealDisk::new(folder.state()),
        &RealDisk::new(folder.state()),
    );
}

#[test]
fn reading_an_absent_state_folder_makes_nothing() {
    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    assert_eq!(content(&disk, Name::Vault), None);
    assert!(disk.keys_empty().unwrap());
    assert!(!folder.state().exists());
    assert_eq!(format!("{disk:?}"), "RealDisk(..)");
}

#[test]
fn a_folder_where_a_file_belongs_is_refused() {
    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    let _lock = disk.lock().unwrap();
    fs::create_dir(folder.state().join("vault")).unwrap();
    assert!(disk.open(Name::Vault).is_err());
    assert!(disk.open_write(Name::Vault).is_err());
}

#[test]
fn real_files_are_private_to_the_owner() {
    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    let _lock = disk.lock().unwrap();
    disk.write_new(Name::Vault, b"v").unwrap();
    disk.write_new(key(), b"k").unwrap();
    let state = folder.state();
    let label = KeyName::new([7; 16]).label();
    let files = [
        state.join("lock"),
        state.join("vault"),
        state.join("keys").join(label),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        for file in &files {
            assert_eq!(mode(file), 0o600);
        }
        for dir in [state.clone(), state.join("keys")] {
            assert_eq!(mode(&dir), 0o700);
        }
    }
    #[cfg(windows)]
    for path in &files {
        let file = fs::File::open(path).unwrap();
        shaar_platform::winfile::validate_owner_only(&file).unwrap();
    }
    #[cfg(not(any(unix, windows)))]
    assert!(files.iter().all(|path| path.is_file()));
}

#[test]
fn a_key_name_takes_only_its_exact_form() {
    let name = KeyName::new([
        0x00, 0x01, 0x0f, 0x10, 0x7f, 0x80, 0xab, 0xcd, 0xef, 0xf0, 0xff, 2, 3, 4, 5, 6,
    ]);
    let label = name.label();
    assert_eq!(label, "addr-00010f107f80abcdeff0ff0203040506");
    assert_eq!(KeyName::parse(&label), Some(name));
    let digits = &label[5..];
    for bad in [
        String::new(),
        ".".to_owned(),
        "..".to_owned(),
        "addr-".to_owned(),
        "addr-..".to_owned(),
        digits.to_owned(),
        format!("addr-{}", &digits[1..]),
        format!("{label}0"),
        format!("addr-{}", digits.to_uppercase()),
        format!("addr-{}/", &digits[1..]),
        format!("addr-{}é", &digits[2..]),
        format!("ADDR-{digits}"),
    ] {
        assert_eq!(KeyName::parse(&bad), None, "{bad:?}");
    }
    assert_eq!(format!("{:?}", Name::Key(name)), "Key(KeyName(..))");
}

/// A slot with `abcd` synced and durable, then `ef` and `gh` appended and not synced.
fn appended() -> MemoryDisk {
    let disk = MemoryDisk::new();
    let slot = Name::Slot(Slot::A);
    let mut file = disk.create_new(slot).unwrap();
    file.write_at(0, b"abcd").unwrap();
    file.sync().unwrap();
    disk.sync_dir(Dir::Root).unwrap();
    file.write_at(4, b"ef").unwrap();
    file.write_at(6, b"gh").unwrap();
    disk
}

#[test]
fn unsynced_data_is_lost_cut_zeroed_or_applied() {
    let disk = appended();
    assert_eq!(disk.unsynced_bytes(), 4);
    let after = |unsynced| content(&disk.crash(unsynced, Entries::Lost), Name::Slot(Slot::A));
    assert_eq!(after(Unsynced::Lost).unwrap(), b"abcd");
    assert_eq!(after(Unsynced::Prefix(0)).unwrap(), b"abcd");
    assert_eq!(after(Unsynced::Prefix(1)).unwrap(), b"abcde");
    assert_eq!(after(Unsynced::Prefix(3)).unwrap(), b"abcdefg");
    assert_eq!(after(Unsynced::Prefix(9)).unwrap(), b"abcdefgh");
    assert_eq!(after(Unsynced::Zeroed).unwrap(), b"abcd\0\0\0\0");
    assert_eq!(after(Unsynced::Applied).unwrap(), b"abcdefgh");
}

#[test]
fn an_unsynced_truncation_is_undone_or_applied() {
    let disk = appended();
    let slot = Name::Slot(Slot::A);
    let mut file = disk.open_write(slot).unwrap();
    file.sync().unwrap();
    file.set_len(0).unwrap();
    let after = |unsynced| content(&disk.crash(unsynced, Entries::Kept), slot).unwrap();
    assert_eq!(after(Unsynced::Lost), b"abcdefgh");
    assert_eq!(after(Unsynced::Prefix(0)), b"");
    assert_eq!(after(Unsynced::Zeroed), b"");
    assert_eq!(after(Unsynced::Applied), b"");
}

#[test]
fn unsynced_folder_entries_are_lost_per_folder() {
    let disk = MemoryDisk::new();
    disk.write_new(Name::Vault, b"v").unwrap();
    disk.write_new(key(), b"k").unwrap();
    let lost = disk.crash(Unsynced::Applied, Entries::Lost);
    assert_eq!(content(&lost, Name::Vault), None);
    assert!(lost.keys_empty().unwrap());

    disk.sync_dir(Dir::Root).unwrap();
    let lost = disk.crash(Unsynced::Applied, Entries::Lost);
    assert_eq!(content(&lost, Name::Vault).unwrap(), b"v");
    assert_eq!(content(&lost, key()), None);

    disk.sync_dir(Dir::Keys).unwrap();
    disk.remove(key()).unwrap();
    disk.write_new(Name::VaultNew, b"w").unwrap();
    disk.sync_dir(Dir::Root).unwrap();
    disk.rename(Name::VaultNew, Name::Vault).unwrap();
    let lost = disk.crash(Unsynced::Applied, Entries::Lost);
    assert_eq!(content(&lost, Name::Vault).unwrap(), b"v");
    assert_eq!(content(&lost, Name::VaultNew).unwrap(), b"w");
    assert_eq!(
        content(&lost, key()).unwrap(),
        b"k",
        "the removal is undone"
    );
    let kept = disk.crash(Unsynced::Applied, Entries::Kept);
    assert_eq!(content(&kept, Name::Vault).unwrap(), b"w");
    assert_eq!(content(&kept, Name::VaultNew), None);
    assert!(kept.keys_empty().unwrap());
}

#[test]
fn a_crash_releases_the_lock_and_makes_what_is_left_durable() {
    let disk = appended();
    let _held = disk.lock().unwrap();
    let after = disk.crash(Unsynced::Applied, Entries::Kept);
    assert!(after.lock().is_ok());
    assert_eq!(after.operations(), 0);
    let twice = after.crash(Unsynced::Lost, Entries::Lost);
    assert_eq!(content(&twice, Name::Slot(Slot::A)).unwrap(), b"abcdefgh");
}

#[test]
fn a_stopped_disk_changes_nothing_more() {
    let disk = MemoryDisk::new();
    disk.stop_after(1);
    let mut file = disk.create_new(Name::Vault).unwrap();
    assert!(file.write_at(0, b"v").is_err());
    assert!(file.sync().is_err());
    assert!(disk.sync_dir(Dir::Root).is_err());
    assert!(disk.remove(Name::Vault).is_err());
    assert_eq!(content(&disk, Name::Vault).unwrap(), b"");
}

#[test]
fn one_failed_call_leaves_a_torn_write_and_the_next_ones_work() {
    let disk = MemoryDisk::new();
    let mut file = disk.create_new(Name::Vault).unwrap();
    disk.fail_nth(1, ErrorKind::StorageFull);
    assert_eq!(
        kind(file.write_at(0, b"abcd")),
        Some(ErrorKind::StorageFull)
    );
    assert_eq!(content(&disk, Name::Vault).unwrap(), b"ab");
    file.write_at(0, b"abcd").unwrap();
    assert_eq!(content(&disk, Name::Vault).unwrap(), b"abcd");

    disk.fail_nth(3, ErrorKind::StorageFull);
    assert_eq!(
        kind(disk.write_new(Name::VaultNew, b"w")),
        Some(ErrorKind::StorageFull),
        "the sync fails"
    );
    assert_eq!(content(&disk, Name::VaultNew), None, "the part is removed");
}

#[test]
fn a_read_only_disk_reads_and_changes_nothing() {
    let disk = MemoryDisk::new();
    disk.write_new(Name::Vault, b"v").unwrap();
    disk.set_read_only(true);
    assert_eq!(content(&disk, Name::Vault).unwrap(), b"v");
    assert_eq!(
        kind(disk.remove(Name::Vault)),
        Some(ErrorKind::PermissionDenied)
    );
    assert_eq!(
        kind(disk.create_new(Name::VaultNew)),
        Some(ErrorKind::PermissionDenied)
    );
    let mut file = disk.open(Name::Vault).unwrap();
    assert!(file.write_at(0, b"w").is_err());
}

#[test]
fn a_zeroed_head_is_followed_by_the_written_tail() {
    let disk = appended();
    let after = |bytes| {
        let found = disk.crash(Unsynced::ZeroHead(bytes), Entries::Lost);
        content(&found, Name::Slot(Slot::A)).unwrap()
    };
    assert_eq!(after(0), b"abcdefgh");
    assert_eq!(after(1), b"abcd\0fgh");
    assert_eq!(after(3), b"abcd\0\0\0h");
    assert_eq!(after(9), b"abcd\0\0\0\0");
}

#[test]
fn what_a_failed_sync_held_is_never_durable() {
    let disk = appended();
    let slot = Name::Slot(Slot::A);
    let mut file = disk.open_write(slot).unwrap();
    disk.fail_nth(1, ErrorKind::Other);
    assert!(file.sync().is_err());
    assert_eq!(content(&disk, slot).unwrap(), b"abcdefgh", "still read");
    file.write_at(8, b"ij").unwrap();
    file.sync().unwrap();
    let after = disk.crash(Unsynced::Lost, Entries::Kept);
    assert_eq!(content(&after, slot).unwrap(), b"abcd\0\0\0\0ij");

    let folder = MemoryDisk::new();
    folder.write_new(Name::Vault, b"v").unwrap();
    folder.fail_nth(1, ErrorKind::Other);
    assert!(folder.sync_dir(Dir::Root).is_err());
    folder.sync_dir(Dir::Root).unwrap();
    assert_eq!(content(&folder, Name::Vault).unwrap(), b"v", "still there");
    let after = folder.crash(Unsynced::Applied, Entries::Lost);
    assert_eq!(content(&after, Name::Vault), None);
}

#[test]
fn a_stop_keeps_any_of_the_unsynced_entry_changes() {
    let disk = MemoryDisk::new();
    let slot = Name::Slot(Slot::A);
    disk.write_new(Name::VaultNew, b"w").unwrap();
    disk.write_new(slot, b"s").unwrap();
    disk.rename(Name::VaultNew, Name::Vault).unwrap();
    assert_eq!(disk.unsynced_entries(), 3);
    assert_eq!(disk.entry_choices().count(), 9);
    let found = |mask| {
        let after = disk.crash(Unsynced::Applied, Entries::Only(mask));
        [Name::VaultNew, Name::Vault, slot].map(|name| content(&after, name).is_some())
    };
    assert_eq!(found(0b000), [false, false, false]);
    assert_eq!(found(0b001), [true, false, false]);
    assert_eq!(found(0b010), [false, false, true]);
    // A rename stands without the creation it moved.
    assert_eq!(found(0b100), [false, true, false]);
    assert_eq!(found(0b101), [false, true, false]);
    assert_eq!(found(0b111), [false, true, true]);
}

#[test]
fn a_long_state_path_takes_every_file() {
    let folder = TempFolder::new();
    let root = folder
        .state()
        .join("a".repeat(120))
        .join("b".repeat(120))
        .join("state");
    assert!(root.as_os_str().len() > 260);
    let disk = RealDisk::new(root);
    let _lock = disk.lock().unwrap();
    disk.write_new(Name::Vault, b"v").unwrap();
    disk.write_new(key(), b"k").unwrap();
    assert_eq!(content(&disk, Name::Vault).unwrap(), b"v");
    assert_eq!(content(&disk, key()).unwrap(), b"k");
}

#[cfg(unix)]
#[test]
fn a_folder_or_file_open_to_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    drop(disk.lock().unwrap());
    disk.write_new(Name::Vault, b"v").unwrap();
    disk.write_new(key(), b"k").unwrap();
    let state = folder.state();
    let keys = state.join("keys");
    let set = |path: &std::path::Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let refused = |name| disk.open(name).err().is_some_and(|e| is_insecure(&e));

    for bad in [0o740, 0o720, 0o704, 0o702] {
        set(&state, bad);
        assert_eq!(disk.lock().err(), Some(LockError::Insecure));
        assert!(refused(Name::Vault) && refused(key()));
        set(&state, 0o700);

        set(&keys, bad);
        assert_eq!(disk.lock().err(), Some(LockError::Insecure));
        assert!(!refused(Name::Vault) && refused(key()));
        set(&keys, 0o700);
    }
    let label = KeyName::new([7; 16]).label();
    for bad in [0o640, 0o620, 0o604, 0o602] {
        set(&state.join("lock"), bad);
        assert_eq!(disk.lock().err(), Some(LockError::Insecure));
        set(&state.join("lock"), 0o600);

        set(&state.join("vault"), bad);
        assert!(refused(Name::Vault) && !refused(key()));
        set(&state.join("vault"), 0o600);

        set(&keys.join(&label), bad);
        assert!(!refused(Name::Vault) && refused(key()));
        set(&keys.join(&label), 0o600);
    }
    assert!(disk.lock().is_ok());
}

/// A file link; `false` where this user may not make one (Windows without the privilege).
#[cfg(any(unix, windows))]
fn link(original: &std::path::Path, link: &std::path::Path) -> bool {
    #[cfg(unix)]
    std::os::unix::fs::symlink(original, link).expect("a link");
    #[cfg(windows)]
    if std::os::windows::fs::symlink_file(original, link).is_err() {
        return false;
    }
    true
}

#[cfg(any(unix, windows))]
#[test]
fn a_link_where_a_file_belongs_is_not_followed() {
    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    let _lock = disk.lock().unwrap();
    let (a, b) = (Name::Slot(Slot::A), Name::Slot(Slot::B));
    disk.write_new(a, b"target").unwrap();
    let at = folder.state().join("journal.b");
    if !link(&folder.state().join("journal.a"), &at) {
        return;
    }
    assert_eq!(kind(disk.open(b)), Some(ErrorKind::InvalidData));
    assert_eq!(kind(disk.open_write(b)), Some(ErrorKind::InvalidData));
    assert_eq!(content(&disk, a).unwrap(), b"target");
    disk.remove(b).unwrap();
    assert_eq!(content(&disk, a).unwrap(), b"target", "only the link went");

    // A link to nothing is not an absent file, and nothing is made through it.
    let nowhere = folder.state().join("nowhere");
    assert!(link(&nowhere, &at));
    assert_eq!(kind(disk.open_write(b)), Some(ErrorKind::InvalidData));
    #[cfg(unix)]
    assert_eq!(kind(disk.create_new(b)), Some(ErrorKind::AlreadyExists));
}

#[cfg(unix)]
#[test]
fn a_pipe_where_a_file_belongs_does_not_block() {
    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    let _lock = disk.lock().unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(folder.state().join("journal.b"))
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    let pipe = Name::Slot(Slot::B);
    assert_eq!(kind(disk.open(pipe)), Some(ErrorKind::InvalidData));
    assert_eq!(kind(disk.open_write(pipe)), Some(ErrorKind::InvalidData));
}

#[cfg(unix)]
#[test]
fn an_empty_folder_open_to_others_is_made_private_and_a_full_one_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let set = |path: &std::path::Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let mode = |path: &std::path::Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    // As a window leaves it, and as Android leaves the folder of an application.
    for open in [0o755, 0o771] {
        let folder = TempFolder::new();
        let state = folder.state();
        fs::create_dir(&state).unwrap();
        set(&state, open);
        let disk = RealDisk::new(state.clone());
        assert_eq!(content(&disk, Name::Vault), None);
        assert_eq!(mode(&state), open, "looking changes nothing");
        drop(disk.lock().unwrap());
        assert_eq!(mode(&state), 0o700);
    }

    let folder = TempFolder::new();
    let state = folder.state();
    fs::create_dir(&state).unwrap();
    fs::write(state.join("other"), b"x").unwrap();
    set(&state, 0o755);
    let disk = RealDisk::new(state.clone());
    assert_eq!(disk.lock().err(), Some(LockError::Insecure));
    assert_eq!(mode(&state), 0o755);
    assert_eq!(fs::read_dir(&state).unwrap().count(), 1, "nothing was made");
}

#[test]
fn only_key_files_count_as_keys() {
    let folder = TempFolder::new();
    let disk = RealDisk::new(folder.state());
    let _lock = disk.lock().unwrap();
    let keys = folder.state().join("keys");
    for other in [".nomedia", "Thumbs.db", "addr-short"] {
        fs::write(keys.join(other), b"").unwrap();
    }
    assert!(disk.keys_empty().unwrap());
    disk.write_new(key(), b"k").unwrap();
    assert!(!disk.keys_empty().unwrap());
}

#[test]
fn each_file_not_known_to_be_durable_has_an_outcome_of_its_own() {
    let disk = MemoryDisk::new();
    let (a, b) = (Name::Slot(Slot::A), Name::Slot(Slot::B));
    for name in [a, b] {
        disk.create_new(name).unwrap().write_at(0, b"x").unwrap();
    }
    disk.sync_dir(Dir::Root).unwrap();
    let choices = disk.data_choices(&[Unsynced::Lost, Unsynced::Applied]);
    let found: Vec<_> = choices
        .iter()
        .map(|data| {
            let after = disk.crash_each(data, Entries::Lost);
            [a, b].map(|name| content(&after, name).unwrap().len())
        })
        .collect();
    assert_eq!(found, [[0, 0], [0, 1], [1, 0], [1, 1]]);
}

#[test]
fn a_change_of_a_failed_folder_sync_may_be_kept_or_not() {
    let disk = MemoryDisk::new();
    disk.write_new(Name::Vault, b"v").unwrap();
    disk.write_new(Name::VaultNew, b"w").unwrap();
    disk.fail_nth(1, ErrorKind::Other);
    assert!(disk.sync_dir(Dir::Root).is_err());
    disk.sync_dir(Dir::Root).unwrap();
    assert_eq!(disk.unsynced_entries(), 2);
    let found = |disk: &MemoryDisk, mask| {
        let after = disk.crash(Unsynced::Applied, Entries::Only(mask));
        [Name::Vault, Name::VaultNew].map(|name| content(&after, name).is_some())
    };
    assert_eq!(found(&disk, 0b00), [false, false]);
    assert_eq!(found(&disk, 0b01), [true, false]);
    assert_eq!(found(&disk, 0b10), [false, true]);

    // A later change of the same name that is synced settles it.
    disk.remove(Name::Vault).unwrap();
    disk.sync_dir(Dir::Root).unwrap();
    assert_eq!(disk.unsynced_entries(), 1);
    assert_eq!(found(&disk, 0b1), [false, true]);
}
