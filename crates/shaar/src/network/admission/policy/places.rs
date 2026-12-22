//! The fallback places of a live table: the keys that get punch, Yggdrasil and
//! carrier resources. Native QUIC and the control channel check the whole table
//! and need no place. Those resources are built at the start and stay: a key
//! that got none of them (also one added at run time) stays native only, while a
//! start key that held a place keeps them when removed and allowed again.

use std::sync::PoisonError;

use super::{Allowlist, KeyAccess};
use crate::identity::PeerKey;

/// How many keys hold a place: the peer bound of the Yggdrasil adapter, which
/// the signaling carrier's bound must cover.
pub(super) const FALLBACK_PLACES: usize = shaar_ygg::MAX_DATAGRAM_PEERS;

const _: () = assert!(FALLBACK_PLACES <= crate::network::signaling::MAX_SIGNALING_PEERS);

impl Allowlist {
    /// The Active keys that would hold a place if a Server started from the table
    /// now, in place order; NOT what a running Server has built, which follows no
    /// later change. Keys that have not moved come first, each group by rank: the
    /// start keys in ascending key order, then each run-time addition. A contact
    /// that accepts a rotation offered to it moves and so ranks itself last; no
    /// remote message ranks a key higher or ranks another key.
    pub(crate) fn places(&self) -> Vec<PeerKey> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        let mut ranked: Vec<(bool, u64, PeerKey)> = table
            .entries
            .iter()
            .filter(|entry| entry.access == KeyAccess::Active)
            .map(|entry| (table.rotations.is_moved(&entry.key), entry.rank, entry.key))
            .collect();
        drop(table);
        ranked.sort_unstable();
        ranked.truncate(FALLBACK_PLACES);
        ranked.into_iter().map(|(.., key)| key).collect()
    }
}
