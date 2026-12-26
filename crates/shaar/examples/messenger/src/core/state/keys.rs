//! The public keys of one contact record, and the key it offers that is not accepted yet.

use shaar::PeerKey;

use super::AddressId;

/// A key that a contact offers to move to, saved before the move is accepted and until it
/// is accepted or refused. It is no key of the contact: no host admits it and no inbound
/// stream is taken for the contact's by it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offered {
    /// The offered key.
    pub target: PeerKey,
    /// The own address whose identity asked: an acceptance is signed by it.
    pub asker: AddressId,
}

/// Why a public-key set was refused; the rejected key is never echoed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContactKeysError {
    /// The set would hold more keys than the model's key limit.
    TooManyKeys,
    /// The key is already one of the set's keys.
    DuplicateKey,
    /// The key is not one of the set's keys.
    UnknownKey,
    /// The current key cannot be removed.
    CurrentKey,
}

/// The public keys of one contact: distinct keys, at least one and at most the model's key
/// limit, one of them current.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContactKeys {
    keys: Vec<PeerKey>,
    current: PeerKey,
    /// Of `keys`, those the contact had before a key that has since proven itself: they are
    /// neither admitted nor dialed. They stay only while a rotation knows the contact by
    /// them.
    spent: Vec<PeerKey>,
}

impl ContactKeys {
    pub(crate) fn single(key: PeerKey) -> Self {
        Self {
            keys: vec![key],
            current: key,
            spent: Vec::new(),
        }
    }

    /// Every key of the contact, oldest first.
    pub fn keys(&self) -> &[PeerKey] {
        &self.keys
    }

    /// The key used for this contact; always one of [`ContactKeys::keys`].
    pub fn current(&self) -> PeerKey {
        self.current
    }

    /// How many keys the contact holds.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Whether `key` is one of the contact's keys.
    pub fn contains(&self, key: PeerKey) -> bool {
        self.keys.contains(&key)
    }

    /// Whether `key` is one of the contact's keys and is not spent: only such a key is
    /// admitted and dialed.
    pub fn is_live(&self, key: PeerKey) -> bool {
        self.contains(key) && !self.spent.contains(&key)
    }

    /// The keys that are not spent, oldest first.
    pub fn live(&self) -> impl Iterator<Item = PeerKey> {
        let keys = self.keys.iter().copied();
        keys.filter(|key| !self.spent.contains(key))
    }

    /// The spent keys.
    pub fn spent(&self) -> &[PeerKey] {
        &self.spent
    }

    /// The order in which to dial the contact: the current key, then the others that are not
    /// spent, newest first, each once. Only keys that were added to the set, nothing
    /// derived.
    pub fn dial_order(&self) -> Vec<PeerKey> {
        let mut order = Vec::with_capacity(self.keys.len());
        order.push(self.current);
        order.extend(
            self.keys
                .iter()
                .rev()
                .copied()
                .filter(|key| *key != self.current && !self.spent.contains(key)),
        );
        order
    }

    /// Adds a non-current key: a repeated key is refused before the key limit.
    pub(crate) fn add(&mut self, key: PeerKey, limit: usize) -> Result<(), ContactKeysError> {
        if self.contains(key) {
            return Err(ContactKeysError::DuplicateKey);
        }
        if self.keys.len() >= limit {
            return Err(ContactKeysError::TooManyKeys);
        }
        self.keys.push(key);
        Ok(())
    }

    /// Removes a non-current key; the others keep their order.
    pub(crate) fn remove(&mut self, key: PeerKey) -> Result<(), ContactKeysError> {
        let Some(index) = self.keys.iter().position(|held| *held == key) else {
            return Err(ContactKeysError::UnknownKey);
        };
        if key == self.current {
            return Err(ContactKeysError::CurrentKey);
        }
        self.keys.remove(index);
        self.spent.retain(|held| *held != key);
        Ok(())
    }

    /// Makes an existing key the current one.
    pub(crate) fn set_current(&mut self, key: PeerKey) -> Result<(), ContactKeysError> {
        if !self.contains(key) {
            return Err(ContactKeysError::UnknownKey);
        }
        self.current = key;
        self.spent.retain(|held| *held != key);
        Ok(())
    }

    /// Spends every key but the current one; `true` when one was not spent before.
    pub(crate) fn spend_others(&mut self) -> bool {
        let current = self.current;
        let spent: Vec<PeerKey> = self
            .keys
            .iter()
            .copied()
            .filter(|key| *key != current)
            .collect();
        let changed = spent.len() != self.spent.len();
        self.spent = spent;
        changed
    }

    /// Spends exactly `spent`, as a snapshot saved them: keys of the set, each once, not the
    /// current one.
    pub(crate) fn restore_spent(&mut self, spent: Vec<PeerKey>) -> Result<(), ContactKeysError> {
        for (index, key) in spent.iter().enumerate() {
            if !self.contains(*key) {
                return Err(ContactKeysError::UnknownKey);
            }
            if *key == self.current {
                return Err(ContactKeysError::CurrentKey);
            }
            if spent[..index].contains(key) {
                return Err(ContactKeysError::DuplicateKey);
            }
        }
        self.spent = spent;
        Ok(())
    }

    /// Whether the invariants hold: one to `limit` keys, all distinct, current included.
    pub(crate) fn is_valid(&self, limit: usize) -> bool {
        let count = self.keys.len();
        (1..=limit).contains(&count)
            && self.keys.contains(&self.current)
            && self
                .keys
                .iter()
                .enumerate()
                .all(|(index, key)| !self.keys[..index].contains(key))
    }
}

#[cfg(test)]
mod tests {
    use shaar::identity::Identity;

    use super::*;
    use crate::core::DisplayName;
    use crate::core::contacts::{ContactId, ConversationId, KeyLabel};
    use crate::core::state::{Change, Command, Model, ModelError};

    fn key(number: u8) -> PeerKey {
        PeerKey::of(&Identity::from_seed([number; 32]))
    }

    #[test]
    fn a_spent_key_is_held_and_not_dialed_until_it_is_current_again() {
        let mut keys = ContactKeys::single(key(1));
        assert!(!keys.spend_others());
        keys.add(key(2), 8).unwrap();
        keys.add(key(3), 8).unwrap();
        keys.set_current(key(2)).unwrap();
        assert_eq!(keys.dial_order(), [key(2), key(3), key(1)]);

        assert!(keys.spend_others());
        assert!(!keys.spend_others());
        assert_eq!(keys.spent(), [key(1), key(3)]);
        assert_eq!(keys.dial_order(), [key(2)]);
        assert_eq!(keys.live().collect::<Vec<_>>(), [key(2)]);
        assert!(keys.contains(key(1)) && !keys.is_live(key(1)));

        keys.set_current(key(1)).unwrap();
        assert_eq!(keys.spent(), [key(3)]);
        keys.remove(key(3)).unwrap();
        assert!(keys.spent().is_empty());
    }

    #[test]
    fn spent_keys_of_a_snapshot_are_keys_of_the_set_each_once_and_not_the_current() {
        let mut keys = ContactKeys::single(key(1));
        keys.add(key(2), 8).unwrap();
        for (spent, refusal) in [
            (vec![key(3)], ContactKeysError::UnknownKey),
            (vec![key(1)], ContactKeysError::CurrentKey),
            (vec![key(2), key(2)], ContactKeysError::DuplicateKey),
        ] {
            assert_eq!(keys.restore_spent(spent), Err(refusal));
        }
        keys.restore_spent(vec![key(2)]).unwrap();
        assert_eq!(keys.spent(), [key(2)]);
    }

    #[test]
    fn an_offered_key_is_no_key_of_the_contact_and_a_snapshot_keeps_it_and_the_spent() {
        let mut model = Model::empty();
        let name = DisplayName::new("Name").unwrap();
        let address = AddressId::new(1);
        let contact = ContactId::new(1);
        for command in [
            Command::AddAddress {
                id: address,
                label: name.clone(),
                key: key(9),
                key_label: KeyLabel::new("own").unwrap(),
            },
            Command::AddContact {
                id: contact,
                address,
                conversation: ConversationId::new(1),
                name,
                key: key(1),
            },
            Command::AddKey {
                contact,
                key: key(2),
            },
            Command::SetCurrentKey {
                contact,
                key: key(2),
            },
            Command::SpendKeys { contact },
            Command::CutKey {
                address,
                key: key(7),
            },
        ] {
            model.apply(command).unwrap();
        }
        let offer = |target| Command::SetOffered {
            contact,
            offered: Some(Offered {
                target,
                asker: address,
            }),
        };
        assert_eq!(model.apply(offer(key(9))), Err(ModelError::OwnKey));
        // A cut key is saved like any other: it becomes no key, and no mark follows.
        let marks = model.cuts().count();
        assert_eq!(model.apply(offer(key(7))).unwrap().len(), 1);
        assert!(model.apply(offer(key(7))).unwrap().is_empty());
        let held = model.contact(contact).unwrap().keys();
        assert_eq!(held.keys(), [key(1), key(2)]);
        assert_eq!(model.cuts().count(), marks);
        assert_eq!(Model::from_snapshot(model.snapshot()), Ok(model));
    }

    #[test]
    fn removing_the_asking_address_repoints_the_offer_to_the_own_address() {
        // Two-byte Wide seeds, each pair distinct, so every key is distinct.
        let key = |pair: u8| {
            let mut seed = [0xD7; 32];
            seed[1] = pair;
            PeerKey::of(&Identity::from_seed(seed))
        };
        let mut model = Model::empty();
        let contact = ContactId::new(1);
        let doomed = ContactId::new(2);
        let survivor = ContactId::new(3);
        let unaffected = ContactId::new(4);
        let third = AddressId::new(3);
        let first = AddressId::new(1);
        let second = AddressId::new(2);
        for command in [
            Command::AddAddress {
                id: first,
                label: DisplayName::new("First").unwrap(),
                key: key(41),
                key_label: KeyLabel::new("own-one").unwrap(),
            },
            Command::AddAddress {
                id: second,
                label: DisplayName::new("Second").unwrap(),
                key: key(42),
                key_label: KeyLabel::new("own-two").unwrap(),
            },
            Command::AddContact {
                id: contact,
                address: first,
                conversation: ConversationId::new(1),
                name: DisplayName::new("Name").unwrap(),
                key: key(43),
            },
            Command::AddContact {
                id: survivor,
                address: first,
                conversation: ConversationId::new(3),
                name: DisplayName::new("Survivor").unwrap(),
                key: key(46),
            },
            Command::AddContact {
                id: doomed,
                address: second,
                conversation: ConversationId::new(2),
                name: DisplayName::new("Doomed").unwrap(),
                key: key(48),
            },
            Command::AddAddress {
                id: third,
                label: DisplayName::new("Retained").unwrap(),
                key: key(50),
                key_label: KeyLabel::new("retained").unwrap(),
            },
            Command::AddContact {
                id: unaffected,
                address: first,
                conversation: ConversationId::new(4),
                name: DisplayName::new("Unaffected").unwrap(),
                key: key(51),
            },
        ] {
            model.apply(command).unwrap();
        }
        let offers = [
            (contact, key(44), second),
            (survivor, key(47), second),
            (doomed, key(49), second),
            (unaffected, key(52), third),
        ];
        for (contact, target, asker) in offers {
            model
                .apply(Command::SetOffered {
                    contact,
                    offered: Some(Offered { target, asker }),
                })
                .unwrap();
        }
        let before = Model::from_snapshot(model.snapshot()).unwrap();
        assert_eq!(before, model);
        for (id, target, asker) in offers {
            assert_eq!(
                before.contact(id).unwrap().offered(),
                Some(Offered { target, asker })
            );
        }

        let changes = model
            .apply(Command::RemoveAddress { address: second })
            .unwrap();
        assert_eq!(
            changes,
            [
                Change::ContactOffered { contact },
                Change::ContactOffered { contact: survivor },
                Change::ContactRemoved { contact: doomed },
                Change::AddressRemoved { address: second },
            ]
        );
        assert_eq!(
            model.contact(contact).unwrap().offered(),
            Some(Offered {
                target: key(44),
                asker: first,
            })
        );
        assert!(model.contact(doomed).is_none());
        assert_eq!(
            model.contact(survivor).unwrap().offered(),
            Some(Offered {
                target: key(47),
                asker: first,
            })
        );
        assert_eq!(
            model.contact(unaffected).unwrap().offered(),
            Some(Offered {
                target: key(52),
                asker: third,
            })
        );
        let restored = Model::from_snapshot(model.snapshot()).unwrap();
        assert_eq!(restored, model);
        let mut model = restored;

        // A snapshot saved before the repair may name an address that is gone; loading it
        // asks from the contact's own address instead.
        let mut legacy = model.snapshot();
        legacy.contacts[0].offered = Some(Offered {
            target: key(44),
            asker: second,
        });
        let repaired = Model::from_snapshot(legacy).unwrap();
        assert_eq!(
            repaired.contact(contact).unwrap().offered(),
            Some(Offered {
                target: key(44),
                asker: first,
            })
        );

        // An unrelated address that reuses the id does not become the asker again.
        model
            .apply(Command::AddAddress {
                id: second,
                label: DisplayName::new("Third").unwrap(),
                key: key(45),
                key_label: KeyLabel::new("own-three").unwrap(),
            })
            .unwrap();
        assert_eq!(
            model.contact(contact).unwrap().offered().unwrap().asker,
            first
        );
        assert_eq!(Model::from_snapshot(model.snapshot()), Ok(model));
    }
}
