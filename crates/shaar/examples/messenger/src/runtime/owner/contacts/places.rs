//! Which keys a starting address names for the fallback places of its Server: with more keys
//! than places and none named, the Server would give them out by public-key order.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use shaar::{AllowList, PeerKey};

use super::super::{Env, Owner};
use crate::core::contacts::Contact;
use crate::core::state::AddressId;

/// How many keys a composed Server gives hole punching and Yggdrasil standby to.
const FALLBACK_PLACES: usize = 16;

impl<E: Env> Owner<E> {
    /// The keys of `admitted` to name, most wanted first: the current keys of the most
    /// recently active contacts, then, while places are left, their other keys. Empty when
    /// every key gets a place anyway.
    ///
    /// A contact was active when the newest message of its conversation entered the history.
    /// Those with no message come last, the newest added first.
    pub(in crate::runtime::owner) fn fallback_places(
        &self,
        address: AddressId,
        admitted: &AllowList,
    ) -> Vec<PeerKey> {
        if admitted.len() <= FALLBACK_PLACES {
            return Vec::new();
        }
        let Some(host) = self.model.address(address).map(|found| found.key()) else {
            return Vec::new();
        };
        // The source and contact key of every entry that a key change brings here: such a
        // contact may still be on the source.
        let incoming: BTreeSet<(PeerKey, PeerKey)> = self
            .changes
            .facts()
            .iter()
            .flat_map(|rotation| {
                let groups = rotation.groups.iter();
                let here = groups.filter(move |group| group.target == Some(host));
                let entries = here.flat_map(|group| &group.contacts);
                entries.map(move |&(key, _)| (rotation.source, key))
            })
            .collect();
        // Another address may hold the same key for a contact that has nothing to do here.
        let brought = |contact: &Contact| {
            let source = self.model.address(contact.address());
            source.is_some_and(|source| {
                let mut keys = contact.keys().keys().iter();
                keys.any(|&key| incoming.contains(&(source.key(), key)))
            })
        };
        let mut ranked: Vec<_> = self
            .model
            .raw_contacts()
            .filter(|contact| contact.address() == address || brought(contact))
            .filter(|contact| contact.keys().live().any(|key| admitted.contains(&key)))
            .map(|contact| {
                let newest = self.history.entries(contact.conversation()).next_back();
                let activity = (newest.map(|entry| entry.time), contact.id());
                (Reverse(activity), contact.keys())
            })
            .collect();
        ranked.sort_unstable_by_key(|found| found.0);
        let current = ranked.iter().map(|(_, keys)| keys.current());
        let others = ranked.iter().flat_map(|(_, keys)| keys.live());
        let mut places = Vec::with_capacity(FALLBACK_PLACES);
        for key in current.chain(others) {
            if places.len() == FALLBACK_PLACES {
                break;
            }
            if admitted.contains(&key) && !places.contains(&key) {
                places.push(key);
            }
        }
        places
    }
}
