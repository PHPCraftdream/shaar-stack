//! The vault: the password parameters and the sealed master key of a state folder.
//!
//! Layout, 123 bytes: the magic `SHAARMVT` (8), the version (1), the mode (1), the Argon2id
//! cost (memory in KiB 4, passes 4, lanes 1; big-endian), the vault id (16), the salt (16), the
//! nonce (24), the master key (32) and a tag (16). In the password mode the master key is
//! sealed with XChaCha20-Poly1305; the 51 bytes before the nonce are associated data. In the open mode
//! the cost, salt and nonce are zeros, the master key is in the clear and the tag is a
//! checksum: it finds damage and protects nothing.
//!
//! A change writes `vault.new`, reads it back and renames it over `vault`, so a stop leaves the
//! old vault or the new one; each unlock writes the vault anew in the same way. A creation makes
//! the marker `creating` durable before any journal file and publishes the vault last: journal
//! files without a vault are those of an unfinished creation only while the marker is there.
//! Every call blocks.

use std::fmt;
use std::io;

use sha2::{Digest, Sha256};
use shaar::identity::KeyCost;
use zeroize::Zeroizing;

use super::disk::{Dir, Disk, LockError, Name, Slot, is_insecure};
use super::seal::{self, KEY_LEN, Key, NONCE_LEN, NoRandom, Random, TAG_LEN};

const MAGIC: &[u8; 8] = b"SHAARMVT";
const VERSION: u8 = 1;
const PASSWORD_MODE: u8 = 1;
const OPEN_MODE: u8 = 2;
const ID_LEN: usize = 16;
const SALT_LEN: usize = 16;

const VERSION_AT: usize = MAGIC.len();
const MODE_AT: usize = VERSION_AT + 1;
const MEMORY_AT: usize = MODE_AT + 1;
const PASSES_AT: usize = MEMORY_AT + 4;
const LANES_AT: usize = PASSES_AT + 4;
const ID_AT: usize = LANES_AT + 1;
const SALT_AT: usize = ID_AT + ID_LEN;
const NONCE_AT: usize = SALT_AT + SALT_LEN;
const MASTER_AT: usize = NONCE_AT + NONCE_LEN;
const TAG_AT: usize = MASTER_AT + KEY_LEN;
const VAULT_LEN: usize = TAG_AT + TAG_LEN;

const KEYS_PURPOSE: &str = "shaar-messenger keys v1";
const JOURNAL_PURPOSE: &str = "shaar-messenger journal v1";
const ROTATIONS_PURPOSE: &str = "shaar-messenger rotations v1";

/// The bytes of a vault file.
type VaultBytes = Zeroizing<[u8; VAULT_LEN]>;

/// What a state folder holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No store yet, or what an unfinished creation left.
    Absent,
    /// A store behind a password.
    NeedsPassword,
    /// A store without a password: anyone who copies the folder reads it.
    Open,
}

/// Why a store was not opened or changed; names no path, label or password.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenError {
    /// Another process or holder uses the folder.
    InUse,
    /// A store is to be made where one is.
    Exists,
    /// There is no store.
    Absent,
    /// An empty password; a store without one is asked for as such.
    EmptyPassword,
    /// The store has a password and none was given.
    PasswordNeeded,
    /// A password was given for a store that has none.
    NoPassword,
    /// The password does not open the vault: it is wrong or the vault is damaged.
    WrongPassword,
    /// The saved data is damaged or a part of it is lost; nothing was touched.
    Damaged,
    /// A newer version of the program wrote the data; nothing was touched.
    Newer,
    /// The folder or a file is owned by another user or open to others (Unix).
    Insecure,
    /// The folder or a file cannot be read.
    Unreadable,
    /// The folder or a file cannot be written.
    Unwritable,
    /// The store was made or its password changed, but the disk did not confirm it: a power
    /// loss may still undo it.
    Unconfirmed,
    /// The cost asked for is outside the bounds.
    BadCost,
    /// The random source of the system failed; nothing was written with a substitute.
    NoRandom,
    /// The file system failed.
    Io,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InUse => "the state folder is in use",
            Self::Exists => "a store already exists",
            Self::Absent => "there is no store",
            Self::EmptyPassword => "the password is empty",
            Self::PasswordNeeded => "the store needs its password",
            Self::NoPassword => "the store has no password",
            Self::WrongPassword => "wrong password or damaged data",
            Self::Damaged => "the saved data is damaged or incomplete",
            Self::Newer => "the saved data is from a newer version",
            Self::Insecure => {
                "the state folder is open to other users: restrict it to its owner \
                 (folders 0700, files 0600)"
            }
            Self::Unreadable => "the state folder cannot be read",
            Self::Unwritable => "the state folder cannot be written",
            Self::Unconfirmed => "the change is made, but the disk did not confirm it",
            Self::BadCost => "the password cost is out of bounds",
            Self::NoRandom => "the system gives no random bytes",
            Self::Io => "the file system failed",
        })
    }
}

impl std::error::Error for OpenError {}

impl From<io::ErrorKind> for OpenError {
    fn from(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => Self::Unwritable,
            _ => Self::Io,
        }
    }
}

impl From<io::Error> for OpenError {
    fn from(error: io::Error) -> Self {
        if is_insecure(&error) {
            Self::Insecure
        } else {
            error.kind().into()
        }
    }
}

impl From<LockError> for OpenError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::InUse => Self::InUse,
            LockError::Insecure => Self::Insecure,
            LockError::Io(kind) => kind.into(),
        }
    }
}

impl From<NoRandom> for OpenError {
    fn from(_: NoRandom) -> Self {
        Self::NoRandom
    }
}

/// The error of a call that only reads.
fn on_read(error: io::Error) -> OpenError {
    match OpenError::from(error) {
        OpenError::Unwritable => OpenError::Unreadable,
        other => other,
    }
}

/// What opening a vault gives: the held lock and the keys of the other files.
pub struct Unlocked<L> {
    #[allow(dead_code, reason = "held for its drop")]
    pub(in crate::store) lock: L,
    pub(in crate::store) vault_id: [u8; ID_LEN],
    pub(in crate::store) keys_key: Key,
    #[allow(dead_code, reason = "read by the journal store, leaf S6")]
    pub(in crate::store) journal_key: Key,
    pub(in crate::store) rotations_key: Key,
}

impl<L> Unlocked<L> {
    fn new(lock: L, vault_id: [u8; ID_LEN], master: &Key) -> Self {
        Self {
            lock,
            vault_id,
            keys_key: seal::subkey(master, &vault_id, KEYS_PURPOSE),
            journal_key: seal::subkey(master, &vault_id, JOURNAL_PURPOSE),
            rotations_key: seal::subkey(master, &vault_id, ROTATIONS_PURPOSE),
        }
    }
}

impl<L> fmt::Debug for Unlocked<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Unlocked { .. }")
    }
}

/// What the folder holds, without a password and without the lock. `Damaged` also for keys or
/// journal files that lost their vault: a new store must not take their place.
pub fn inspect<D: Disk>(disk: &D) -> Result<State, OpenError> {
    let state = |bytes: VaultBytes| {
        if bytes[MODE_AT] == PASSWORD_MODE {
            State::NeedsPassword
        } else {
            State::Open
        }
    };
    if let Some(bytes) = read(disk)? {
        return Ok(state(bytes));
    }
    let exists = |name| disk.exists(name).map_err(on_read);
    let journals = exists(Name::Slot(Slot::A))? || exists(Name::Slot(Slot::B))?;
    let lost = !disk.keys_empty().map_err(on_read)? || (journals && !exists(Name::Creating)?);
    if !lost {
        return Ok(State::Absent);
    }
    // Another holder may have finished making the store since the first look.
    read(disk)?.map(state).ok_or(OpenError::Damaged)
}

/// Makes a store: with `password`, or without any when it is `None`. `initialize` writes the
/// journal files of the new store, durably, before the vault is published; a stop or an error
/// until then leaves no store. After `Unconfirmed` the store is there: unlock it.
pub(in crate::store) fn create<D: Disk>(
    disk: &D,
    password: Option<&str>,
    cost: KeyCost,
    initialize: impl FnOnce(&Unlocked<D::Lock>) -> Result<(), OpenError>,
) -> Result<Unlocked<D::Lock>, OpenError> {
    create_with(disk, password, cost, seal::os_random, initialize)
}

pub(in crate::store) fn create_with<D: Disk>(
    disk: &D,
    password: Option<&str>,
    cost: KeyCost,
    random: Random,
    initialize: impl FnOnce(&Unlocked<D::Lock>) -> Result<(), OpenError>,
) -> Result<Unlocked<D::Lock>, OpenError> {
    check_new(password, cost)?;
    let lock = disk.lock()?;
    if inspect(disk)? != State::Absent {
        return Err(OpenError::Exists);
    }
    let mut vault_id = [0_u8; ID_LEN];
    let mut master = Key::default();
    random(&mut vault_id)?;
    random(&mut master[..])?;
    let bytes = encode(&vault_id, &master, password, cost, random)?;
    let unlocked = Unlocked::new(lock, vault_id, &master);
    discard_unfinished(disk)?;
    let marked = disk.write_new(Name::Creating, &[]).map_err(OpenError::from);
    let published =
        marked.and_then(|()| publish(disk, &bytes, password, &master, || initialize(&unlocked)));
    if let Err(error) = published {
        // The first error is the one to report; what stays, the next creation removes.
        let _ = discard_unfinished(disk);
        return Err(error);
    }
    confirm(disk)?;
    // The store is made. A marker that stays, the next unlock removes.
    let _ = disk
        .remove(Name::Creating)
        .and_then(|()| disk.sync_dir(Dir::Root));
    Ok(unlocked)
}

/// Opens the store. `None` opens only a store made without a password, and a password only one
/// behind a password. The vault is written anew, which also removes a `vault.new` left by a
/// stop.
pub(in crate::store) fn unlock<D: Disk>(
    disk: &D,
    password: Option<&str>,
) -> Result<Unlocked<D::Lock>, OpenError> {
    let (lock, bytes) = locked(disk)?;
    let master = master_of(&bytes, password)?;
    renew(disk, &bytes)?;
    Ok(Unlocked::new(lock, vault_id_of(&bytes), &master))
}

/// Seals the same master key under another password, or none (`new` is `None`), at `cost`.
/// The keys of the other files stay, so an old copy of the vault still opens with the old
/// password. Takes the lock itself; an open store changes its password itself.
pub fn change_password<D: Disk>(
    disk: &D,
    old: Option<&str>,
    new: Option<&str>,
    cost: KeyCost,
) -> Result<(), OpenError> {
    change_password_with(disk, old, new, cost, seal::os_random)
}

pub(in crate::store) fn change_password_with<D: Disk>(
    disk: &D,
    old: Option<&str>,
    new: Option<&str>,
    cost: KeyCost,
    random: Random,
) -> Result<(), OpenError> {
    check_new(new, cost)?;
    let (_lock, bytes) = locked(disk)?;
    rewrap(disk, &bytes, old, new, cost, random)
}

/// [`change_password`] under the lock that `opened` holds. The caller runs one at a time.
pub(in crate::store) fn change_password_held<D: Disk>(
    disk: &D,
    opened: &Unlocked<D::Lock>,
    old: Option<&str>,
    new: Option<&str>,
    cost: KeyCost,
) -> Result<(), OpenError> {
    check_new(new, cost)?;
    let bytes = read(disk)?.ok_or(OpenError::Absent)?;
    if vault_id_of(&bytes) != opened.vault_id {
        return Err(OpenError::Damaged);
    }
    rewrap(disk, &bytes, old, new, cost, seal::os_random)
}

fn rewrap<D: Disk>(
    disk: &D,
    bytes: &VaultBytes,
    old: Option<&str>,
    new: Option<&str>,
    cost: KeyCost,
    random: Random,
) -> Result<(), OpenError> {
    let master = master_of(bytes, old)?;
    let next = encode(&vault_id_of(bytes), &master, new, cost, random)?;
    disk.remove_if_present(Name::VaultNew)?;
    if let Err(error) = publish(disk, &next, new, &master, || Ok(())) {
        // The first error is the one to report; a leftover is removed at the next unlock.
        let _ = disk.remove_if_present(Name::VaultNew);
        return Err(error);
    }
    confirm(disk)
}

/// The lock and the vault of an existing store; an absent one gets no folder.
fn locked<D: Disk>(disk: &D) -> Result<(D::Lock, VaultBytes), OpenError> {
    if inspect(disk)? == State::Absent {
        return Err(OpenError::Absent);
    }
    let lock = disk.lock()?;
    // Read again: a change may have ended before the lock was taken.
    let bytes = read(disk)?.ok_or(OpenError::Absent)?;
    Ok((lock, bytes))
}

fn check_new(password: Option<&str>, cost: KeyCost) -> Result<(), OpenError> {
    match password {
        Some("") => Err(OpenError::EmptyPassword),
        Some(_) if !cost.within_bounds() => Err(OpenError::BadCost),
        _ => Ok(()),
    }
}

/// The vault, checked for everything that no password is needed to see.
fn read<D: Disk>(disk: &D) -> Result<Option<VaultBytes>, OpenError> {
    let mut buf = Zeroizing::new([0_u8; VAULT_LEN + 1]);
    let found = disk.read_into(Name::Vault, &mut buf[..]).map_err(on_read)?;
    let Some(length) = found else {
        return Ok(None);
    };
    if length <= VERSION_AT || !buf.starts_with(MAGIC) {
        return Err(OpenError::Damaged);
    }
    if buf[VERSION_AT] > VERSION {
        return Err(OpenError::Newer);
    }
    if buf[VERSION_AT] != VERSION || length != VAULT_LEN {
        return Err(OpenError::Damaged);
    }
    let mut bytes = Zeroizing::new([0_u8; VAULT_LEN]);
    bytes.copy_from_slice(&buf[..VAULT_LEN]);
    let known = match bytes[MODE_AT] {
        PASSWORD_MODE => cost_of(&bytes).within_bounds(),
        OPEN_MODE => true,
        _ => false,
    };
    if known {
        Ok(Some(bytes))
    } else {
        Err(OpenError::Damaged)
    }
}

fn cost_of(bytes: &VaultBytes) -> KeyCost {
    let word = |at: usize| {
        let mut word = [0; 4];
        word.copy_from_slice(&bytes[at..at + 4]);
        u32::from_be_bytes(word)
    };
    KeyCost {
        memory_kib: word(MEMORY_AT),
        passes: word(PASSES_AT),
        lanes: bytes[LANES_AT],
    }
}

fn vault_id_of(bytes: &VaultBytes) -> [u8; ID_LEN] {
    let mut id = [0; ID_LEN];
    id.copy_from_slice(&bytes[ID_AT..SALT_AT]);
    id
}

fn checksum(bytes: &[u8]) -> [u8; TAG_LEN] {
    let mut tag = [0; TAG_LEN];
    tag.copy_from_slice(&Sha256::digest(bytes)[..TAG_LEN]);
    tag
}

fn encode(
    vault_id: &[u8; ID_LEN],
    master: &Key,
    password: Option<&str>,
    cost: KeyCost,
    random: Random,
) -> Result<VaultBytes, OpenError> {
    let mut bytes = Zeroizing::new([0_u8; VAULT_LEN]);
    bytes[..VERSION_AT].copy_from_slice(MAGIC);
    bytes[VERSION_AT] = VERSION;
    bytes[ID_AT..SALT_AT].copy_from_slice(vault_id);
    let Some(password) = password else {
        bytes[MODE_AT] = OPEN_MODE;
        bytes[MASTER_AT..TAG_AT].copy_from_slice(&master[..]);
        let tag = checksum(&bytes[..TAG_AT]);
        bytes[TAG_AT..].copy_from_slice(&tag);
        return Ok(bytes);
    };
    bytes[MODE_AT] = PASSWORD_MODE;
    bytes[MEMORY_AT..PASSES_AT].copy_from_slice(&cost.memory_kib.to_be_bytes());
    bytes[PASSES_AT..LANES_AT].copy_from_slice(&cost.passes.to_be_bytes());
    bytes[LANES_AT] = cost.lanes;
    random(&mut bytes[SALT_AT..NONCE_AT])?;
    let kek =
        seal::password_key(password, &bytes[SALT_AT..NONCE_AT], cost).ok_or(OpenError::BadCost)?;
    let mut sealed = master.clone();
    // The cipher itself binds the nonce, so the associated data ends before it.
    let (nonce, tag) = seal::seal(&kek, random, &bytes[..NONCE_AT], &mut sealed[..])?;
    bytes[NONCE_AT..MASTER_AT].copy_from_slice(&nonce);
    bytes[MASTER_AT..TAG_AT].copy_from_slice(&sealed[..]);
    bytes[TAG_AT..].copy_from_slice(&tag);
    Ok(bytes)
}

/// The master key of a vault that [`read`] accepted.
fn master_of(bytes: &VaultBytes, password: Option<&str>) -> Result<Key, OpenError> {
    let mut master = Key::default();
    master.copy_from_slice(&bytes[MASTER_AT..TAG_AT]);
    let mut tag = [0; TAG_LEN];
    tag.copy_from_slice(&bytes[TAG_AT..]);
    if bytes[MODE_AT] == OPEN_MODE {
        // A given password never opens an unprotected store: it was not the one expected.
        return match password {
            Some(_) => Err(OpenError::NoPassword),
            None if checksum(&bytes[..TAG_AT]) == tag => Ok(master),
            None => Err(OpenError::Damaged),
        };
    }
    let password = password.ok_or(OpenError::PasswordNeeded)?;
    let kek = seal::password_key(password, &bytes[SALT_AT..NONCE_AT], cost_of(bytes))
        .ok_or(OpenError::Damaged)?;
    let mut nonce = [0; NONCE_LEN];
    nonce.copy_from_slice(&bytes[NONCE_AT..MASTER_AT]);
    if seal::open(&kek, &nonce, &bytes[..NONCE_AT], &mut master[..], &tag) {
        Ok(master)
    } else {
        Err(OpenError::WrongPassword)
    }
}

/// Removes what an unfinished creation left: the journal files first, durably, and only then
/// `vault.new` and the marker that says whose they are.
fn discard_unfinished<D: Disk>(disk: &D) -> io::Result<()> {
    disk.remove_if_present(Name::Slot(Slot::A))?;
    disk.remove_if_present(Name::Slot(Slot::B))?;
    disk.sync_dir(Dir::Root)?;
    disk.remove_if_present(Name::VaultNew)?;
    disk.remove_if_present(Name::Creating)
}

/// Writes `vault.new` and reads it back.
fn stage<D: Disk>(disk: &D, bytes: &VaultBytes) -> Result<(), OpenError> {
    disk.write_new(Name::VaultNew, &bytes[..])?;
    let mut read = Zeroizing::new([0_u8; VAULT_LEN + 1]);
    let length = disk.read_into(Name::VaultNew, &mut read[..])?;
    if length != Some(VAULT_LEN) || read[..VAULT_LEN] != bytes[..] {
        return Err(OpenError::Io);
    }
    Ok(())
}

/// Stages a new vault, checks that `password` opens it, runs `before`, and renames it over
/// `vault`. After an error the old state stands; [`confirm`] makes the rename durable.
fn publish<D: Disk>(
    disk: &D,
    bytes: &VaultBytes,
    password: Option<&str>,
    master: &Key,
    before: impl FnOnce() -> Result<(), OpenError>,
) -> Result<(), OpenError> {
    stage(disk, bytes)?;
    if *master_of(bytes, password)? != **master {
        return Err(OpenError::Io);
    }
    // What marks a creation is durable before any file that `before` makes.
    disk.sync_dir(Dir::Root)?;
    before()?;
    // And what it made, before the vault that vouches for it.
    disk.sync_dir(Dir::Root)?;
    disk.rename(Name::VaultNew, Name::Vault)?;
    Ok(())
}

/// Writes the opened vault anew. A rename whose folder sync failed is not made durable by a
/// later sync, and what is now built on the store must not outlive its vault. A folder that
/// takes no new file is also found here, not at the first save.
fn renew<D: Disk>(disk: &D, bytes: &VaultBytes) -> Result<(), OpenError> {
    disk.remove_if_present(Name::VaultNew)?;
    let written = stage(disk, bytes).and_then(|()| Ok(disk.rename(Name::VaultNew, Name::Vault)?));
    if let Err(error) = written {
        // The first error is the one to report; a leftover is removed at the next unlock.
        let _ = disk.remove_if_present(Name::VaultNew);
        return Err(error);
    }
    disk.sync_dir(Dir::Root)?;
    // The vault is durable: the marker of its creation goes, for good.
    match disk.remove(Name::Creating) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => {
            removed?;
            Ok(disk.sync_dir(Dir::Root)?)
        }
    }
}

/// The rename took effect; only its durability can still fail.
fn confirm<D: Disk>(disk: &D) -> Result<(), OpenError> {
    disk.sync_dir(Dir::Root).map_err(|_| OpenError::Unconfirmed)
}
