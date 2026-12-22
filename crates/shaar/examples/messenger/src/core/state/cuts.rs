//! What a lost or stale rotation journal must not undo: the keys cut from an address, and
//! that such a journal exists at all.
//!
//! A mark is (address, contact key). It is set before the `Rotator` is asked to cut, and it
//! covers every key of the records that hold the key, also the ones they get later. Only
//! [`Command::LetBack`](super::Command::LetBack) lifts it: accepting, unblocking, removing
//! and adding the contact again leave it. A mark goes only with its address.

use std::collections::BTreeSet;

use shaar::PeerKey;

use super::{AddressId, Model, ModelError, ensure};

/// Most cut marks one model holds, the lifted ones included. At the bound a new mark is
/// refused; none is ever dropped for room.
pub const MAX_CUT_MARKS: usize = 4096;

/// What the user last said of a key on an address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CutState {
    /// Cut: the address admits the key by no rule.
    Cut,
    /// Let back: a cut that the rotation journal still records counts no more.
    LetBack,
}

/// One cut mark.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutMark {
    /// The address the key was cut from.
    pub address: AddressId,
    /// The contact key.
    pub key: PeerKey,
    /// Cut, or let back.
    pub state: CutState,
}

/// A mark's place: by key first, so the addresses of one key lie together.
pub(super) type CutPlace = (PeerKey, AddressId);

impl Model {
    /// Whether a rotation journal was ever begun: a missing one is then lost, not new.
    pub fn expects_rotations(&self) -> bool {
        self.rotations_expected
    }

    /// The mark of `key` on `address`, if any.
    pub fn cut_state(&self, address: AddressId, key: PeerKey) -> Option<CutState> {
        self.cuts.get(&(key, address)).copied()
    }

    /// Whether `key` is cut from `address`.
    pub fn is_cut(&self, address: AddressId, key: PeerKey) -> bool {
        self.cut_state(address, key) == Some(CutState::Cut)
    }

    /// Every mark, ascending by key and then address.
    pub fn cuts(&self) -> impl Iterator<Item = CutMark> {
        self.cuts.iter().map(|(&(key, address), &state)| CutMark {
            address,
            key,
            state,
        })
    }

    /// How many more marks fit.
    pub fn cut_room(&self) -> usize {
        MAX_CUT_MARKS.saturating_sub(self.cuts.len())
    }

    /// The places that a cut or a lift of `key` on `address` covers: the key and every key
    /// of a record that holds it, wherever that record is now.
    pub(super) fn covered(&self, address: AddressId, key: PeerKey) -> BTreeSet<CutPlace> {
        let mut covered = BTreeSet::from([(key, address)]);
        for record in self.raw_contacts() {
            if record.keys().contains(key) {
                let keys = record.keys().keys().iter();
                covered.extend(keys.map(|&held| (held, address)));
            }
        }
        covered
    }

    /// The places to cut when a record that holds `held` gets `key`: on every address that
    /// has one of these keys cut, all of them.
    pub(super) fn following(&self, held: &[PeerKey], key: PeerKey) -> BTreeSet<CutPlace> {
        let keys: Vec<PeerKey> = held.iter().copied().chain([key]).collect();
        let addresses: BTreeSet<AddressId> = keys
            .iter()
            .flat_map(|&key| {
                let all = (key, AddressId::new(0))..=(key, AddressId::new(u64::MAX));
                self.cuts.range(all)
            })
            .filter(|&(_, &state)| state == CutState::Cut)
            .map(|(&(_, address), _)| address)
            .collect();
        addresses
            .into_iter()
            .flat_map(|address| keys.iter().map(move |&key| (key, address)))
            .collect()
    }

    /// Whether the marks of `places` fit.
    pub(super) fn room_for(&self, places: &BTreeSet<CutPlace>) -> Result<(), ModelError> {
        let new = places
            .iter()
            .filter(|place| !self.cuts.contains_key(place))
            .count();
        ensure(new <= self.cut_room(), ModelError::TooManyCutMarks)
    }

    /// Marks every place, or none; `true` when a mark changed.
    pub(super) fn mark(
        &mut self,
        places: BTreeSet<CutPlace>,
        state: CutState,
    ) -> Result<bool, ModelError> {
        self.room_for(&places)?;
        let mut changed = false;
        for place in places {
            changed |= self.cuts.insert(place, state) != Some(state);
        }
        Ok(changed)
    }

    /// Restores one mark of a snapshot exactly as it was saved.
    pub(crate) fn restore_cut(&mut self, mark: CutMark) -> Result<(), ModelError> {
        ensure(
            self.address(mark.address).is_some(),
            ModelError::UnknownAddress(mark.address),
        )?;
        let place = (mark.key, mark.address);
        ensure(
            !self.cuts.contains_key(&place),
            ModelError::Invariant("a cut mark is repeated"),
        )?;
        self.mark(BTreeSet::from([place]), mark.state).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use shaar::identity::Identity;

    use super::*;
    use crate::core::DisplayName;
    use crate::core::contacts::{ContactId, ConversationId, KeyLabel, TrustState};
    use crate::core::state::{Change, Command};

    const ONE: AddressId = AddressId::new(1);
    const TWO: AddressId = AddressId::new(2);

    fn key(number: u64) -> PeerKey {
        let mut seed = [3; 32];
        seed[..8].copy_from_slice(&number.to_be_bytes());
        PeerKey::of(&Identity::from_seed(seed))
    }

    fn step(model: &mut Model, command: Command) -> Vec<Change> {
        model.apply(command).expect("the command is accepted")
    }

    fn two_addresses() -> Model {
        let mut model = Model::empty();
        for (address, held) in [(ONE, 901), (TWO, 902)] {
            let command = Command::AddAddress {
                id: address,
                label: DisplayName::new("Address").unwrap(),
                key: key(held),
                key_label: KeyLabel::new(&format!("s{held}")).unwrap(),
            };
            step(&mut model, command);
        }
        model
    }

    fn add(model: &mut Model, address: AddressId, id: u64, held: u64) {
        let command = Command::AddContact {
            id: ContactId::new(id),
            address,
            conversation: ConversationId::new(id),
            name: DisplayName::new("Contact").unwrap(),
            key: key(held),
        };
        step(model, command);
    }

    fn add_key(id: u64, held: u64) -> Command {
        Command::AddKey {
            contact: ContactId::new(id),
            key: key(held),
        }
    }

    fn cut(address: AddressId, held: u64) -> Command {
        Command::CutKey {
            address,
            key: key(held),
        }
    }

    fn lift(address: AddressId, held: u64) -> Command {
        Command::LetBack {
            address,
            key: key(held),
        }
    }

    fn cut_keys(model: &Model, address: AddressId) -> Vec<u64> {
        (1..=9)
            .filter(|&number| model.is_cut(address, key(number)))
            .collect()
    }

    #[test]
    fn a_cut_covers_the_records_that_hold_the_key_wherever_they_are() {
        let mut model = two_addresses();
        // The record moved: it is on the second address, the cut is on the first.
        add(&mut model, TWO, 1, 1);
        step(&mut model, add_key(1, 2));
        add(&mut model, ONE, 2, 3);
        let marked = vec![Change::CutMarked { address: ONE }];
        assert_eq!(step(&mut model, cut(ONE, 1)), marked);
        assert_eq!(cut_keys(&model, ONE), [1, 2]);
        assert!(cut_keys(&model, TWO).is_empty());
        assert!(step(&mut model, cut(ONE, 1)).is_empty());
        assert_eq!(model.check(), Ok(()));
        let unknown = AddressId::new(9);
        assert_eq!(
            model.apply(cut(unknown, 1)),
            Err(ModelError::UnknownAddress(unknown))
        );
    }

    #[test]
    fn only_letting_back_lifts_a_mark() {
        let mut model = two_addresses();
        add(&mut model, ONE, 1, 1);
        step(&mut model, cut(ONE, 1));
        let contact = ContactId::new(1);
        for trust in [
            TrustState::Accepted,
            TrustState::Blocked,
            TrustState::Accepted,
        ] {
            step(&mut model, Command::SetTrust { contact, trust });
        }
        step(&mut model, Command::RemoveContact { contact });
        add(&mut model, ONE, 1, 1);
        assert!(model.is_cut(ONE, key(1)));
        let lifted = vec![Change::CutLifted { address: ONE }];
        assert_eq!(step(&mut model, lift(ONE, 1)), lifted);
        assert_eq!(model.cut_state(ONE, key(1)), Some(CutState::LetBack));
        assert!(step(&mut model, lift(ONE, 1)).is_empty());
        step(&mut model, cut(ONE, 1));
        assert!(model.is_cut(ONE, key(1)));
    }

    #[test]
    fn a_new_key_of_a_cut_contact_is_cut_on_the_same_addresses() {
        let mut model = two_addresses();
        add(&mut model, TWO, 1, 1);
        step(&mut model, cut(ONE, 1));
        step(&mut model, add_key(1, 2));
        assert_eq!(cut_keys(&model, ONE), [1, 2]);
        assert!(cut_keys(&model, TWO).is_empty());
        // Removing the old key leaves the new one cut.
        let contact = ContactId::new(1);
        step(
            &mut model,
            Command::SetCurrentKey {
                contact,
                key: key(2),
            },
        );
        step(
            &mut model,
            Command::RemoveKey {
                contact,
                key: key(1),
            },
        );
        assert_eq!(cut_keys(&model, ONE), [1, 2]);
        // A marked key brings its mark to the record that gets it.
        add(&mut model, ONE, 2, 3);
        step(&mut model, add_key(2, 1));
        assert_eq!(cut_keys(&model, ONE), [1, 2, 3]);
        // A lifted mark does not spread.
        step(&mut model, lift(ONE, 3));
        step(&mut model, add_key(2, 4));
        assert_eq!(cut_keys(&model, ONE), [2]);
    }

    #[test]
    fn a_removed_address_takes_its_own_marks_only() {
        let mut model = two_addresses();
        step(&mut model, cut(ONE, 1));
        step(&mut model, cut(TWO, 1));
        step(&mut model, Command::RemoveAddress { address: ONE });
        let left: Vec<CutMark> = model.cuts().collect();
        let kept = CutMark {
            address: TWO,
            key: key(1),
            state: CutState::Cut,
        };
        assert_eq!(left, [kept]);
        assert_eq!(model.check(), Ok(()));
    }

    #[test]
    fn a_full_set_refuses_a_new_mark_and_drops_none() {
        let mut model = two_addresses();
        add(&mut model, ONE, 1, 1);
        step(&mut model, cut(ONE, 1));
        for number in 1..MAX_CUT_MARKS as u64 {
            step(&mut model, cut(TWO, 1000 + number));
        }
        assert_eq!(model.cut_room(), 0);
        let before = model.clone();
        for command in [cut(ONE, 7), lift(ONE, 7), add_key(1, 2)] {
            assert_eq!(model.apply(command), Err(ModelError::TooManyCutMarks));
            assert_eq!(model, before);
        }
        // What is marked may still be lifted and cut.
        step(&mut model, lift(ONE, 1));
        step(&mut model, cut(ONE, 1));
        assert_eq!(model.check(), Ok(()));
    }

    #[test]
    fn a_snapshot_keeps_marks_and_the_journal_flag_and_refuses_bad_ones() {
        let mut model = two_addresses();
        assert!(!model.expects_rotations());
        let expected = vec![Change::RotationsExpected];
        assert_eq!(step(&mut model, Command::ExpectRotations), expected);
        assert!(step(&mut model, Command::ExpectRotations).is_empty());
        add(&mut model, ONE, 1, 1);
        step(&mut model, add_key(1, 2));
        step(&mut model, cut(ONE, 1));
        step(&mut model, lift(TWO, 3));
        let snapshot = model.snapshot();
        assert!(snapshot.rotations_expected);
        assert_eq!(snapshot.cuts.len(), 3);
        assert_eq!(Model::from_snapshot(snapshot.clone()), Ok(model));

        let mut twice = snapshot.clone();
        twice.cuts.push(twice.cuts[0]);
        let repeated = ModelError::Invariant("a cut mark is repeated");
        assert_eq!(Model::from_snapshot(twice), Err(repeated));
        let mut lost = snapshot.clone();
        lost.cuts[0].address = AddressId::new(9);
        let unknown = ModelError::UnknownAddress(AddressId::new(9));
        assert_eq!(Model::from_snapshot(lost), Err(unknown));
        let mut over = snapshot;
        over.cuts = (0..=MAX_CUT_MARKS as u64)
            .map(|number| CutMark {
                address: ONE,
                key: key(1000 + number),
                state: CutState::Cut,
            })
            .collect();
        assert_eq!(Model::from_snapshot(over), Err(ModelError::TooManyCutMarks));
    }
}
