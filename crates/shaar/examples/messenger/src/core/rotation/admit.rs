//! Whom the host of one address admits while keys change.

use std::collections::{BTreeMap, BTreeSet};

use shaar::PeerKey;

use super::{Progress, Records, RotationFacts, own_addresses};
use crate::core::contacts::{Contact, ContactId, TrustState};
use crate::core::state::{AddressId, Model};

/// Every key the host of `address` admits, each once. A record counts when it is accepted and
/// `saved` says so; an unknown address admits nobody.
///
/// Admitted are the keys of the records of the address, of the records that a rotation
/// brings to it, and of the records that moved away from it, on any later address. Keys of a
/// record cut from this address, or of a record of this address that does not count, are
/// admitted by no rule.
pub fn admitted(
    model: &Model,
    rotations: &[RotationFacts],
    address: AddressId,
    saved: impl Fn(ContactId) -> bool,
) -> BTreeSet<PeerKey> {
    let Some(host) = model.address(address).map(|found| found.key()) else {
        return BTreeSet::new();
    };
    let counts = |record: &Contact| record.trust() == TrustState::Accepted && saved(record.id());
    let mut admitted = BTreeSet::new();
    let mut shut = BTreeSet::new();
    for record in model.contacts_of(address) {
        if counts(record) {
            admitted.extend(record.keys().keys());
        } else {
            shut.extend(record.keys().keys());
        }
    }
    let own = own_addresses(model);
    let records = Records::of(model);
    let moves = moves(rotations);
    for rotation in rotations {
        let source = own.get(&rotation.source).copied();
        let outgoing = rotation.source == host;
        for group in &rotation.groups {
            let incoming = group.target == Some(host);
            let later = match group.target {
                Some(target) if outgoing => lineage(&moves, target),
                _ => BTreeSet::new(),
            };
            for &(key, progress) in &group.contacts {
                if incoming
                    && (progress.is_pending() || progress.is_moved())
                    && let Some(record) = source.and_then(|from| records.get(from, key))
                    && counts(record)
                {
                    admitted.extend(record.keys().keys());
                }
                if !outgoing {
                    continue;
                }
                let moved_on = later
                    .iter()
                    .filter_map(|target| records.get(*own.get(target)?, key));
                match progress {
                    Progress::Moved => {
                        let found: Vec<&Contact> = moved_on.collect();
                        if found.iter().all(|record| counts(record)) {
                            for record in found {
                                admitted.extend(record.keys().keys());
                            }
                        }
                    }
                    Progress::Cut | Progress::MovedCut => {
                        shut.insert(key);
                        let here = records.get(address, key);
                        for record in here.into_iter().chain(moved_on) {
                            shut.extend(record.keys().keys());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    admitted.retain(|key| !shut.contains(key));
    admitted
}

/// The targets that contacts accepted to move to, by source.
fn moves(rotations: &[RotationFacts]) -> BTreeMap<PeerKey, Vec<PeerKey>> {
    let mut moves: BTreeMap<PeerKey, Vec<PeerKey>> = BTreeMap::new();
    for rotation in rotations {
        for group in &rotation.groups {
            if let Some(target) = group.target
                && group
                    .contacts
                    .iter()
                    .any(|(_, progress)| progress.is_moved())
            {
                moves.entry(rotation.source).or_default().push(target);
            }
        }
    }
    moves
}

/// `first` and every key that accepted moves lead to from it.
fn lineage(moves: &BTreeMap<PeerKey, Vec<PeerKey>>, first: PeerKey) -> BTreeSet<PeerKey> {
    let mut found = BTreeSet::from([first]);
    let mut next = vec![first];
    while let Some(from) = next.pop() {
        for &target in moves.get(&from).into_iter().flatten() {
            if found.insert(target) {
                next.push(target);
            }
        }
    }
    found
}
