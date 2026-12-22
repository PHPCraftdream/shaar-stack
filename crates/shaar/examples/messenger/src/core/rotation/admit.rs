//! Whom the host of an address admits while keys change.

use std::collections::{BTreeMap, BTreeSet};

use shaar::PeerKey;

use super::{Progress, Records, RotationFacts, own_addresses};
use crate::core::contacts::{Contact, ContactId, TrustState};
use crate::core::state::{AddressId, CutState, Model};

/// What every address's answer reads, built once for one model and one view.
pub struct Admission<'a> {
    model: &'a Model,
    rotations: &'a [RotationFacts],
    own: BTreeMap<PeerKey, AddressId>,
    records: Records<'a>,
    by_address: BTreeMap<AddressId, Vec<&'a Contact>>,
    /// The targets of accepted moves, by source and the key that moved.
    moves: BTreeMap<(PeerKey, PeerKey), Vec<PeerKey>>,
}

impl<'a> Admission<'a> {
    /// Indexes the model and the rotations.
    pub fn new(model: &'a Model, rotations: &'a [RotationFacts]) -> Self {
        let mut by_address: BTreeMap<AddressId, Vec<&Contact>> = BTreeMap::new();
        for record in model.raw_contacts() {
            by_address.entry(record.address()).or_default().push(record);
        }
        let mut moves: BTreeMap<(PeerKey, PeerKey), Vec<PeerKey>> = BTreeMap::new();
        for rotation in rotations {
            for group in &rotation.groups {
                let Some(target) = group.target else {
                    continue;
                };
                for &(key, progress) in &group.contacts {
                    if progress.is_moved() {
                        moves
                            .entry((rotation.source, key))
                            .or_default()
                            .push(target);
                    }
                }
            }
        }
        Self {
            model,
            rotations,
            own: own_addresses(model),
            records: Records::of(model),
            by_address,
            moves,
        }
    }

    /// The answers for a journal that cannot be opened, or is missing although
    /// [`Model::expects_rotations`].
    ///
    /// Each address admits its own accepted records, but for its cut marks. A redirected
    /// contact stays admitted on its source: it may have moved, which only the lost file
    /// says, but the old address stays valid until the user cuts the contact, and every cut
    /// is marked in the model first. No target admits a contact that is not on it yet, and no
    /// old address admits one that has moved: nothing says where either came from.
    pub fn without_view(model: &'a Model) -> Self {
        Self::new(model, &[])
    }

    /// Every key the host of `address` admits, each once. A record counts when it is
    /// accepted, `saved` says so and none of its keys is cut from the address; an unknown
    /// address admits nobody.
    ///
    /// Admitted are the keys that are not spent of the records of the address, of the records that a rotation
    /// brings to it, and of the records that moved away from it, on any later address. Keys
    /// cut from this address, by a mark of the model or by the view unless the user let them
    /// back, and the other keys of their record, are admitted by no rule. So are the keys of
    /// a record of this address that does not count.
    pub fn admitted(
        &self,
        address: AddressId,
        saved: impl Fn(ContactId) -> bool,
    ) -> BTreeSet<PeerKey> {
        let Some(host) = self.model.address(address).map(|found| found.key()) else {
            return BTreeSet::new();
        };
        let cut = |key: &PeerKey| self.model.is_cut(address, *key);
        let counts = |record: &Contact| {
            record.trust() == TrustState::Accepted
                && saved(record.id())
                && !record.keys().keys().iter().any(cut)
        };
        let mut admitted = BTreeSet::new();
        let mut shut = BTreeSet::new();
        for record in self.by_address.get(&address).into_iter().flatten() {
            if counts(record) {
                admitted.extend(record.keys().live());
            } else {
                shut.extend(record.keys().keys());
            }
        }
        for rotation in self.rotations {
            let source = self.own.get(&rotation.source).copied();
            let outgoing = rotation.source == host;
            for group in &rotation.groups {
                let incoming = group.target == Some(host);
                for &(key, progress) in &group.contacts {
                    if incoming
                        && (progress.is_pending() || progress.is_moved())
                        && !rotation.never_offered(progress)
                        && let Some(record) = source.and_then(|from| self.records.get(from, key))
                        && counts(record)
                    {
                        admitted.extend(record.keys().live());
                    }
                    let Some(target) = group.target.filter(|_| outgoing) else {
                        continue;
                    };
                    // A cut of the journal that the user lifted since counts no more.
                    let lifted = self.model.cut_state(address, key) == Some(CutState::LetBack);
                    match progress {
                        Progress::Cut | Progress::MovedCut if !lifted => {
                            shut.insert(key);
                            let here = self.records.get(address, key);
                            for record in here.into_iter().chain(self.moved_on(target, key)) {
                                shut.extend(record.keys().keys());
                            }
                        }
                        Progress::Moved | Progress::MovedCut => {
                            let found: Vec<&Contact> = self.moved_on(target, key).collect();
                            if found.iter().all(|record| counts(record)) {
                                for record in found {
                                    admitted.extend(record.keys().live());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        admitted.retain(|key| !shut.contains(key) && !cut(key));
        admitted
    }

    /// The records holding `key` that are where a move to `target` led: on `target`, or
    /// further on by moves of keys that the record itself holds.
    pub(super) fn moved_on(
        &self,
        target: PeerKey,
        key: PeerKey,
    ) -> impl Iterator<Item = &'a Contact> {
        self.records.holding(key).filter(move |record| {
            self.model
                .address(record.address())
                .is_some_and(|address| self.leads(record, target, address.key()))
        })
    }

    /// Whether moves of `record`'s keys lead from `from` to `to`, or both are one.
    fn leads(&self, record: &Contact, from: PeerKey, to: PeerKey) -> bool {
        let mut found = BTreeSet::from([from]);
        let mut next = vec![from];
        while let Some(at) = next.pop() {
            if at == to {
                return true;
            }
            for &key in record.keys().keys() {
                for &target in self.moves.get(&(at, key)).into_iter().flatten() {
                    if found.insert(target) {
                        next.push(target);
                    }
                }
            }
        }
        false
    }
}
