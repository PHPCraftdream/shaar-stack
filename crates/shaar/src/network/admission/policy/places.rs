//! The fallback places of a live table: the keys that get punch, Yggdrasil and
//! carrier resources. Native QUIC and the control channel check the whole table
//! and need no place. The punch links of a relay-less Server and the Yggdrasil
//! payload bindings follow the places as they change; a key that a lane dials
//! gets a link and a binding also without a place, and a binding is kept while a
//! connection of its key is live. With a pinned relay the
//! carrier resources are built at the start and stay until the Server stops: a
//! removed or refused key gets no handshake through them, though its carrier
//! link still comes up, a key added at run time gets none of them, and a start
//! key that held a place keeps them when removed and allowed again.

use std::sync::PoisonError;

use tokio::sync::watch;

use super::{Allowlist, Entry, KeyAccess};
use crate::identity::PeerKey;

/// How many keys hold a place: the peer bound of the Yggdrasil adapter, which
/// the signaling carrier's bound must cover.
pub(crate) const FALLBACK_PLACES: usize = shaar_ygg::MAX_DATAGRAM_PEERS;

const _: () = assert!(FALLBACK_PLACES <= crate::network::signaling::MAX_SIGNALING_PEERS);

impl Allowlist {
    /// The Active keys that hold a place in the table as it is now, in place
    /// order. The punch desk and the payload bindings follow it; the carrier that a
    /// running Server has built at its start follows no later change. Keys that have not moved come first, each group by rank: the
    /// named start keys as given, the other start keys in ascending key order,
    /// then each run-time addition. A contact that accepts a rotation offered to
    /// it moves and so ranks itself last; no remote message ranks a key higher or
    /// ranks another key.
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

    /// Ranks `named` first, in the order given (a repeated name counts once, at
    /// its first position); every other key keeps its order behind them. A name
    /// the table does not hold is skipped.
    pub(crate) fn prioritize(&self, named: &[PeerKey]) {
        if named.is_empty() {
            return;
        }
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        let before = by_rank(&table.entries);
        let shift = named.len() as u64;
        for entry in &mut table.entries {
            entry.rank += shift;
        }
        table.next_rank += shift;
        for (rank, key) in named.iter().enumerate().rev() {
            if let Ok(at) = table.entries.binary_search_by(|entry| entry.key.cmp(key)) {
                table.entries[at].rank = rank as u64;
            }
        }
        if by_rank(&table.entries) != before {
            table.changed();
        }
    }

    /// A counter that rises once for each effective change of the keys, their
    /// access or their moves, and when the last session of a key that is not allowed ends. Subscribe BEFORE the first [`Self::places`] read,
    /// so that no change is missed; keep no borrow of the value across a call
    /// into the table.
    pub(crate) fn changes(&self) -> watch::Receiver<u64> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        table.generation.subscribe()
    }
}

/// The pause of one key, read live by whoever dials that key.
pub(crate) struct KeyPause {
    allowlist: Allowlist,
    key: PeerKey,
    changes: watch::Receiver<u64>,
}

impl KeyPause {
    pub(crate) fn new(allowlist: Allowlist, key: PeerKey) -> Self {
        let changes = allowlist.changes();
        Self {
            allowlist,
            key,
            changes,
        }
    }

    /// Whether the key is paused now.
    pub(crate) fn is_on(&self) -> bool {
        self.allowlist.is_paused(self.key)
    }

    /// Resolves once the key is paused (`on`) or is not. cancel-safe: YES.
    pub(crate) async fn turns(&mut self, on: bool) {
        while self.is_on() != on {
            if self.changes.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// The keys of `entries` in rank order; ranks are distinct.
fn by_rank(entries: &[Entry]) -> Vec<PeerKey> {
    let mut ranked: Vec<(u64, PeerKey)> = entries
        .iter()
        .map(|entry| (entry.rank, entry.key))
        .collect();
    ranked.sort_unstable();
    ranked.into_iter().map(|(_, key)| key).collect()
}
