//! One process-wide key lease per facade `Server`: every live [`Server::start`],
//! [`Server::run`] (direct or composed) and therefore [`Peer::start`] in this
//! process holds exactly one lease on its own [`PeerKey`], so two live facade
//! Servers can never share one key. The lease holds no lock across an `.await`;
//! its set lives behind a small `std::sync::Mutex` in a `OnceLock`, and lock
//! poisoning is tolerated via `PoisonError::into_inner`.
//!
//! Honest scope limit: this lease covers only facade Servers in THIS process.
//! It does not cover other processes, other devices holding the same seed, or
//! crate-internal roles (`ServerRole`/the CLI path) that bypass the facade.
//!
//! [`Server::start`]: crate::startup::facade::Server::start
//! [`Server::run`]: crate::startup::facade::Server::run
//! [`Peer::start`]: crate::startup::facade::Peer::start

use std::collections::HashSet;
use std::fmt;
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::identity::PeerKey;

static LEASED: OnceLock<Mutex<HashSet<PeerKey>>> = OnceLock::new();

fn leased() -> &'static Mutex<HashSet<PeerKey>> {
    LEASED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Why the SDK refused a Server address operation.
///
/// More variants may be added in later versions: match with a wildcard arm.
/// The key lease this error reports covers only facade Servers in this
/// process: other processes, other devices holding the same seed and
/// crate-internal roles that bypass the facade are not covered.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// Another live Server in this process already holds this key.
    KeyInUse,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyInUse => {
                f.write_str("another live Server in this process holds this key")
            }
        }
    }
}

impl std::error::Error for AddressError {}

/// One facade Server's exclusive hold on its key; the drop gives the key back.
pub(in crate::startup::facade) struct KeyLease {
    key: PeerKey,
}

impl KeyLease {
    /// Acquires the exclusive process-wide lease on `key`, or refuses with
    /// [`AddressError::KeyInUse`] when another live Server in this process
    /// already holds it. No lock is held beyond the insert.
    pub(in crate::startup::facade) fn acquire(key: PeerKey) -> Result<Self, AddressError> {
        let inserted = leased()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key);
        if inserted {
            Ok(Self { key })
        } else {
            Err(AddressError::KeyInUse)
        }
    }
}

impl Drop for KeyLease {
    fn drop(&mut self) {
        leased()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl fmt::Debug for KeyLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted: the leased key is identity material and never prints.
        f.write_str("KeyLease(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    /// A unique multi-byte seed for one test: the `l5Ru` prefix marks the
    /// FLEX-L5a lease tests and `tag` keeps parallel tests from colliding on
    /// the process-wide set.
    fn lease_key(tag: u8) -> PeerKey {
        let mut seed = [tag; 32];
        seed[..4].copy_from_slice(b"l5Ru");
        seed[4] = tag;
        PeerKey::of(&Identity::from_seed(seed))
    }

    #[test]
    fn acquire_refuse_release_reacquire() {
        let key = lease_key(0x11);
        let first = KeyLease::acquire(key).expect("a free key is leased");
        assert!(
            KeyLease::acquire(key).is_err(),
            "a leased key is refused with KeyInUse"
        );
        drop(first);
        KeyLease::acquire(key).expect("a released key leases again");
    }

    #[test]
    fn debug_is_redacted() {
        let key = lease_key(0x44);
        let lease = KeyLease::acquire(key).expect("leased");
        let text = format!("{lease:?}");
        assert!(text.contains("KeyLease"), "the Debug names the type");
        let key_text = format!("{key:?}");
        assert!(
            !text.contains(&key_text),
            "the Debug never prints the key text"
        );
    }

    #[test]
    fn address_error_display_debug_and_source() {
        let error = AddressError::KeyInUse;
        assert_eq!(
            error.to_string(),
            "another live Server in this process holds this key"
        );
        assert_eq!(format!("{error:?}"), "KeyInUse");
        assert!(std::error::Error::source(&error).is_none());
    }
}
