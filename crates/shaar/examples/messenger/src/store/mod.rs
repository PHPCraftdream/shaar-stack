//! The messenger's state on disk: what survives a restart. Every call that touches a file
//! blocks: run it off the async executor.

pub mod disk;
pub mod journal;
pub mod keys;
mod seal;
#[cfg(test)]
mod tests;
pub mod vault;

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use shaar::JournalSeal;
use shaar::identity::KeyCost;

use self::disk::{Disk, KeyName, RealDisk};
use self::journal::slots::{self, Sealer};
use self::keys::FileKeys;
use self::seal::{NONCE_LEN, TAG_LEN};
use self::vault::{OpenError, Unlocked};

/// An opened store. Every part it hands out shares it, so the lock of the state folder is held
/// until the `Store`, every part and every call of a part still running are gone.
pub struct Store<D: Disk> {
    opened: Arc<Opened<D>>,
}

/// What the parts share.
struct Opened<D: Disk> {
    disk: D,
    unlocked: Unlocked<D::Lock>,
    /// One password change at a time: two would write one `vault.new`. Only such a change
    /// takes it.
    changing: Mutex<()>,
    /// A journal writer lives: there is never a second one.
    writing: AtomicBool,
    /// The key files this run has removed durably. Held over a removal: the owner and the
    /// journal remove the same keys, and two removals of one file must not meet.
    removed: Mutex<BTreeSet<KeyName>>,
}

impl<D: Disk> Store<D> {
    /// Makes a store in the state folder of `disk`, with `password` or without any, and opens
    /// it. After `Unconfirmed` the store is there: unlock it. Blocks.
    pub fn create(disk: D, password: Option<&str>, cost: KeyCost) -> Result<Self, OpenError> {
        let unlocked = vault::create(&disk, password, cost, |opened| {
            Ok(slots::initialize(&disk, &Sealer::new(opened))?)
        })?;
        Ok(Self::over(disk, unlocked))
    }

    /// Opens the store of `disk`. `None` opens only a store made without a password, and a
    /// password only one behind a password. Blocks.
    pub fn unlock(disk: D, password: Option<&str>) -> Result<Self, OpenError> {
        let unlocked = vault::unlock(&disk, password)?;
        Ok(Self::over(disk, unlocked))
    }

    fn over(disk: D, unlocked: Unlocked<D::Lock>) -> Self {
        Self {
            opened: Arc::new(Opened {
                disk,
                unlocked,
                changing: Mutex::new(()),
                writing: AtomicBool::new(false),
                removed: Mutex::default(),
            }),
        }
    }

    /// The key files.
    pub fn keys(&self) -> FileKeys<D> {
        FileKeys::new(Arc::clone(&self.opened))
    }

    /// The seal of the rotation journal of this store.
    fn rotation_seal(&self) -> RotationSeal<D> {
        RotationSeal {
            opened: Arc::clone(&self.opened),
        }
    }

    /// [`vault::change_password`] while the store is open, under its lock. Blocks.
    pub fn change_password(
        &self,
        old: Option<&str>,
        new: Option<&str>,
        cost: KeyCost,
    ) -> Result<(), OpenError> {
        let opened = &*self.opened;
        let _one = opened
            .changing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        vault::change_password_held(&opened.disk, &opened.unlocked, old, new, cost)
    }
}

impl Store<RealDisk> {
    /// The file of the rotation journal in the state folder and its seal, for
    /// [`SdkNet::with_rotations`](crate::runtime::net::SdkNet::with_rotations). Blocks.
    pub fn rotation_journal(&self) -> io::Result<(PathBuf, RotationSeal<RealDisk>)> {
        let path = self.opened.disk.rotations_path()?;
        Ok((path, self.rotation_seal()))
    }
}

/// The seal of the rotation journal: XChaCha20-Poly1305 under a subkey of its own, with the
/// vault id bound in and a fresh nonce for every write. The sealed form is the nonce, the
/// ciphertext and the tag. It is a part of the store: the folder stays locked while it lives.
pub struct RotationSeal<D: Disk> {
    opened: Arc<Opened<D>>,
}

impl<D: Disk> JournalSeal for RotationSeal<D> {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let unlocked = &self.opened.unlocked;
        let mut out = Vec::with_capacity(NONCE_LEN + plain.len() + TAG_LEN);
        out.resize(NONCE_LEN, 0);
        out.extend_from_slice(plain);
        let (key, aad) = (&unlocked.rotations_key, &unlocked.vault_id);
        let (nonce, tag) = seal::seal(key, seal::os_random, aad, &mut out[NONCE_LEN..]).ok()?;
        out[..NONCE_LEN].copy_from_slice(&nonce);
        out.extend_from_slice(&tag);
        Some(out)
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        let unlocked = &self.opened.unlocked;
        let (nonce, rest) = sealed.split_first_chunk::<NONCE_LEN>()?;
        let (body, tag) = rest.split_last_chunk::<TAG_LEN>()?;
        let mut plain = body.to_vec();
        let (key, aad) = (&unlocked.rotations_key, &unlocked.vault_id);
        seal::open(key, nonce, aad, &mut plain, tag).then_some(plain)
    }
}

impl<D: Disk> fmt::Debug for RotationSeal<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RotationSeal { .. }")
    }
}

impl<D: Disk> fmt::Debug for Store<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Store { .. }")
    }
}
