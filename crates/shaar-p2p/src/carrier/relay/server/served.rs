//! Whom a relay serves: a fixed set of peers or a list that changes while it runs.

use std::collections::HashSet;
use std::sync::Arc;

use libp2p::{PeerId, identity::PublicKey};
use tokio::sync::watch;

/// The keys that a relay serves.
#[derive(Clone)]
pub enum Served {
    /// These keys, until the relay stops.
    Fixed(Arc<HashSet<PeerId>>),
    /// The keys of a list that changes while the relay runs.
    Live(LiveKeys),
}

type Allows = dyn Fn(&[u8; 32]) -> bool + Send + Sync;

/// A list of Ed25519 keys that is asked anew at each connection and after each change.
#[derive(Clone)]
pub struct LiveKeys {
    allows: Arc<Allows>,
    changes: watch::Receiver<u64>,
}

impl LiveKeys {
    /// `changes` has to be told after each removal: only then is `allows` asked about the peers
    /// that are connected.
    pub fn new(
        allows: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
        changes: watch::Receiver<u64>,
    ) -> Self {
        Self {
            allows: Arc::new(allows),
            changes,
        }
    }
}

impl Served {
    pub(super) fn fixed(peers: impl IntoIterator<Item = PeerId>) -> Self {
        Self::Fixed(Arc::new(peers.into_iter().collect()))
    }

    pub(super) fn contains(&self, peer: &PeerId) -> bool {
        match self {
            Self::Fixed(peers) => peers.contains(peer),
            Self::Live(keys) => ed25519_key(peer).is_some_and(|key| (keys.allows)(&key)),
        }
    }

    /// Resolves after a change of the list; never for a fixed one. Cancel-safe.
    pub(super) async fn changed(&mut self) {
        if let Self::Live(keys) = self
            && keys.changes.changed().await.is_ok()
        {
            return;
        }
        std::future::pending().await
    }
}

/// The key that an Ed25519 peer ID spells out.
fn ed25519_key(peer: &PeerId) -> Option<[u8; 32]> {
    let key = PublicKey::try_decode_protobuf(peer.as_ref().digest()).ok()?;
    Some(key.try_into_ed25519().ok()?.to_bytes())
}
