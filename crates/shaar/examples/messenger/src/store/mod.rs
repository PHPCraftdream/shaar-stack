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
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use shaar::identity::KeyCost;

use self::disk::{Disk, KeyName};
use self::journal::slots::{self, Sealer};
use self::keys::FileKeys;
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

impl<D: Disk> fmt::Debug for Store<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Store { .. }")
    }
}
