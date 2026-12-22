//! The fallback places of a live table: the keys that get punch, Yggdrasil and
//! carrier resources. Native QUIC and the control channel check the whole table
//! and need no place.

use std::sync::PoisonError;

use super::{Allowlist, KeyAccess};
use crate::identity::PeerKey;

/// How many keys hold a place: the peer bound of the Yggdrasil adapter, which
/// the signaling carrier's bound must cover.
pub(super) const FALLBACK_PLACES: usize = shaar_ygg::MAX_DATAGRAM_PEERS;

const _: () = assert!(FALLBACK_PLACES <= crate::network::signaling::MAX_SIGNALING_PEERS);

impl Allowlist {
    /// The Active keys that hold a place, in place order: a pure function of the
    /// live table, so no remote message changes it. Keys that have not moved come
    /// first, each group by rank: the start keys in ascending key order, then each
    /// run-time addition. What was built from an earlier answer follows no change.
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
