//! The key files: one sealed file of a fixed size per address, in `keys/`.
//!
//! Layout, 113 bytes: the magic `SHAARMKY` (8), the version (1), the nonce (24), the text form
//! of the key padded with spaces to 64 bytes and sealed with XChaCha20-Poly1305, and the tag
//! (16). The associated data are the magic, the version, the vault id and the label, so a file
//! that was renamed, swapped or taken from another store is refused.
//!
//! A label is `addr-` and 32 random hex digits, not taken from the key: a listing of the folder
//! does not tell which published addresses the device owns.

pub mod bundle;

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::sync::{Arc, MutexGuard, PoisonError};

use shaar::identity::Identity;
use zeroize::Zeroizing;

use super::Opened;
use super::disk::{Dir, Disk, KeyName, Name};
use super::seal::{self, NONCE_LEN, Random, TAG_LEN};
use crate::core::contacts::KeyLabel;
use crate::runtime::data::{KeyStore, StoreError};

const MAGIC: &[u8; 8] = b"SHAARMKY";
const VERSION: u8 = 1;
/// The padded text of a key; the longest text form of the SDK fits.
const TEXT_LEN: usize = 64;
const ID_LEN: usize = 16;
const LABEL_LEN: usize = 37;

const VERSION_AT: usize = MAGIC.len();
const NONCE_AT: usize = VERSION_AT + 1;
const TEXT_AT: usize = NONCE_AT + NONCE_LEN;
const TAG_AT: usize = TEXT_AT + TEXT_LEN;
const FILE_LEN: usize = TAG_AT + TAG_LEN;
const AAD_LEN: usize = NONCE_AT + ID_LEN + LABEL_LEN;

/// The keys of an opened [`Store`](super::Store).
pub struct FileKeys<D: Disk> {
    opened: Arc<Opened<D>>,
    random: Random,
}

impl<D: Disk> FileKeys<D> {
    pub(super) fn new(opened: Arc<Opened<D>>) -> Self {
        Self {
            opened,
            random: seal::os_random,
        }
    }

    /// The same keys with another source of the label and the nonce.
    #[cfg(test)]
    pub(super) fn with_random(mut self, random: Random) -> Self {
        self.random = random;
        self
    }

    /// Removes durably the files of the keys of removed addresses; the journal calls it at the
    /// start with the labels it remembers. Running it again changes nothing. After an error a
    /// file may remain, so no label is to be forgotten. Blocks.
    pub fn purge<'a>(
        &self,
        labels: impl IntoIterator<Item = &'a KeyLabel>,
    ) -> Result<(), StoreError> {
        let disk = &self.opened.disk;
        let mut removed = removed(&self.opened);
        let names: Vec<KeyName> = labels
            .into_iter()
            .filter_map(|label| KeyName::parse(label.as_str()))
            .filter(|name| !removed.contains(name))
            .collect();
        if names.is_empty() {
            return Ok(());
        }
        let mut gone = Vec::with_capacity(names.len());
        let mut result = Ok(());
        for name in names {
            match remove_key(disk, name) {
                Ok(()) => gone.push(name),
                Err(_) => result = Err(StoreError::Failed),
            }
        }
        disk.sync_dir(Dir::Keys).map_err(failed)?;
        removed.extend(gone);
        result
    }
}

impl<D: Disk> fmt::Debug for FileKeys<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKeys { .. }")
    }
}

// A label that is not of the form of this store names no file of it.
impl<D: Disk> KeyStore for FileKeys<D> {
    async fn create(&self) -> Result<(KeyLabel, Identity), StoreError> {
        let opened = Arc::clone(&self.opened);
        let random = self.random;
        blocking(move || create_key(&opened, random)).await
    }

    async fn put(&self, identity: Identity) -> Result<KeyLabel, StoreError> {
        let opened = Arc::clone(&self.opened);
        let random = self.random;
        blocking(move || store_key(&opened, random, &identity)).await
    }

    async fn load(&self, label: &KeyLabel) -> Result<Identity, StoreError> {
        let name = KeyName::parse(label.as_str()).ok_or(StoreError::Missing)?;
        let opened = Arc::clone(&self.opened);
        blocking(move || load_key(&opened, name)).await
    }

    async fn delete(&self, label: &KeyLabel) -> Result<(), StoreError> {
        let Some(name) = KeyName::parse(label.as_str()) else {
            return Ok(());
        };
        let opened = Arc::clone(&self.opened);
        blocking(move || delete_key(&opened, name)).await
    }
}

/// The files removed durably, and the right to remove one.
fn removed<D: Disk>(opened: &Opened<D>) -> MutexGuard<'_, BTreeSet<KeyName>> {
    opened
        .removed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn delete_key<D: Disk>(opened: &Opened<D>, name: KeyName) -> Result<(), StoreError> {
    let mut removed = removed(opened);
    // Touching it again could fail for no reason: Windows refuses a name that is still going.
    if removed.contains(&name) {
        return Ok(());
    }
    remove_key(&opened.disk, name).map_err(failed)?;
    opened.disk.sync_dir(Dir::Keys).map_err(failed)?;
    removed.insert(name);
    Ok(())
}

/// Removes a key file; only `sync_dir` makes that durable. A file that is not there is made
/// and removed again: the sync of an earlier removal may have failed, and a later sync writes
/// the folder only if it changed again.
fn remove_key<D: Disk>(disk: &D, name: KeyName) -> io::Result<()> {
    let file = Name::Key(name);
    match disk.remove(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match disk.create_new(file) {
                Ok(made) => drop(made),
                // A creation that did not finish left it; it is removed below.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            disk.remove_if_present(file)
        }
        removed => removed,
    }
}

/// Runs disk work off the async executor. Dropping the future does not stop the work.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    // A join error is a panic or a runtime that is going away.
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or(Err(StoreError::Failed))
}

/// The cause is dropped: a store error names nothing.
fn failed<E>(_: E) -> StoreError {
    StoreError::Failed
}

fn associated(vault_id: &[u8; ID_LEN], name: KeyName) -> [u8; AAD_LEN] {
    let mut aad = [0; AAD_LEN];
    aad[..VERSION_AT].copy_from_slice(MAGIC);
    aad[VERSION_AT] = VERSION;
    aad[NONCE_AT..NONCE_AT + ID_LEN].copy_from_slice(vault_id);
    aad[NONCE_AT + ID_LEN..].copy_from_slice(name.label().as_bytes());
    aad
}

/// Stores a new key; it is durable when this returns it.
fn create_key<D: Disk>(
    opened: &Opened<D>,
    random: Random,
) -> Result<(KeyLabel, Identity), StoreError> {
    let identity = Identity::generate();
    let label = store_key(opened, random, &identity)?;
    Ok((label, identity))
}

/// Writes the file of a key under a new label; it is durable when this returns.
fn store_key<D: Disk>(
    opened: &Opened<D>,
    random: Random,
    identity: &Identity,
) -> Result<KeyLabel, StoreError> {
    let mut drawn = [0_u8; 16];
    random(&mut drawn).map_err(failed)?;
    let name = KeyName::new(drawn);
    let label = KeyLabel::new(&name.label()).map_err(failed)?;

    let text = identity.export_text().map_err(failed)?;
    let mut sealed = Zeroizing::new([b' '; TEXT_LEN]);
    sealed
        .get_mut(..text.len())
        .ok_or(StoreError::Failed)?
        .copy_from_slice(text.as_bytes());
    let unlocked = &opened.unlocked;
    let aad = associated(&unlocked.vault_id, name);
    let (nonce, tag) =
        seal::seal(&unlocked.keys_key, random, &aad, &mut sealed[..]).map_err(failed)?;

    let mut bytes = [0_u8; FILE_LEN];
    bytes[..VERSION_AT].copy_from_slice(MAGIC);
    bytes[VERSION_AT] = VERSION;
    bytes[NONCE_AT..TEXT_AT].copy_from_slice(&nonce);
    bytes[TEXT_AT..TAG_AT].copy_from_slice(&sealed[..]);
    bytes[TAG_AT..].copy_from_slice(&tag);

    let file = Name::Key(name);
    opened.disk.write_new(file, &bytes).map_err(failed)?;
    if opened.disk.sync_dir(Dir::Keys).is_err() {
        // The first error is the one to report; a leftover would be named by no address.
        let _ = opened.disk.remove(file);
        return Err(StoreError::Failed);
    }
    Ok(label)
}

fn load_key<D: Disk>(opened: &Opened<D>, name: KeyName) -> Result<Identity, StoreError> {
    let mut bytes = [0_u8; FILE_LEN + 1];
    let length = opened
        .disk
        .read_into(Name::Key(name), &mut bytes)
        .map_err(failed)?
        .ok_or(StoreError::Missing)?;
    if length != FILE_LEN || !bytes.starts_with(MAGIC) || bytes[VERSION_AT] != VERSION {
        return Err(StoreError::Failed);
    }
    let mut nonce = [0; NONCE_LEN];
    nonce.copy_from_slice(&bytes[NONCE_AT..TEXT_AT]);
    let mut tag = [0; TAG_LEN];
    tag.copy_from_slice(&bytes[TAG_AT..FILE_LEN]);
    let mut text = Zeroizing::new([0_u8; TEXT_LEN]);
    text.copy_from_slice(&bytes[TEXT_AT..TAG_AT]);
    let unlocked = &opened.unlocked;
    let aad = associated(&unlocked.vault_id, name);
    if !seal::open(&unlocked.keys_key, &nonce, &aad, &mut text[..], &tag) {
        return Err(StoreError::Failed);
    }
    let text = std::str::from_utf8(&text[..]).map_err(failed)?;
    Identity::from_text(text).map_err(failed)
}
