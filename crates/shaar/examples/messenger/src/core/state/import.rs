//! What a keys file holds and how it joins a model. Pure: the caller stores the secret keys
//! and saves the result. Nothing that is already in the model is changed or removed.

use std::collections::{HashMap, HashSet};

use shaar::PeerKey;
use shaar::identity::Identity;

use super::{AddressId, Command, CutState, Model, ModelError, Snapshot};
use crate::core::DisplayName;
use crate::core::contacts::{
    ContactId, ContactPhase, ContactSnapshot, ConversationId, KeyLabel, MAX_CONTACTS_PER_ADDRESS,
    Offered, TrustState,
};

/// Own addresses with their secret keys and contacts. `Debug` shows no key material.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub addresses: Vec<BundleAddress>,
}

#[derive(Clone, Debug)]
pub struct BundleAddress {
    pub name: DisplayName,
    pub identity: Identity,
    pub contacts: Vec<BundleContact>,
    pub cuts: Vec<(PeerKey, CutState)>,
}

#[derive(Clone, Debug)]
pub struct BundleContact {
    pub name: DisplayName,
    pub keys: Vec<PeerKey>,
    pub current: PeerKey,
    pub spent: Vec<PeerKey>,
    pub trust: TrustState,
    /// The offered key and the index in [`Bundle::addresses`] of the address that asked.
    pub offered: Option<(PeerKey, usize)>,
}

/// The first free ids.
#[derive(Clone, Copy, Debug)]
pub struct NextIds {
    pub address: u64,
    pub contact: u64,
    pub conversation: u64,
}

/// The model with a bundle joined to it.
#[derive(Debug)]
pub struct Merged {
    pub model: Model,
    /// The addresses that are new.
    pub addresses: Vec<AddressId>,
    /// The contacts that are new.
    pub contacts: Vec<ContactId>,
    /// Addresses and contacts of the bundle that a conflict kept out. A contact that is
    /// there already counts too.
    pub skipped: usize,
    pub next: NextIds,
}

/// Why nothing of a bundle was taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportError {
    /// A bound of the model would be passed.
    Limit,
    /// The bundle does not describe a valid model.
    Invalid,
    /// A new address has no stored key.
    NoLabel,
}

impl From<ModelError> for ImportError {
    fn from(error: ModelError) -> Self {
        match error {
            ModelError::TooManyAddresses
            | ModelError::TooManyContacts
            | ModelError::TooManyCutMarks
            | ModelError::TooManyKeys => Self::Limit,
            _ => Self::Invalid,
        }
    }
}

/// The bundle of a snapshot; `identities` are the keys of its addresses, in their order.
/// `None` when their number differs.
pub fn bundle_of(snapshot: &Snapshot, identities: Vec<Identity>) -> Option<Bundle> {
    if identities.len() != snapshot.addresses.len() {
        return None;
    }
    let index = |id: AddressId| snapshot.addresses.iter().position(|held| held.id == id);
    let addresses = snapshot
        .addresses
        .iter()
        .zip(identities)
        .map(|(address, identity)| BundleAddress {
            name: address.label.clone(),
            identity,
            contacts: snapshot
                .contacts
                .iter()
                .filter(|contact| contact.address == address.id)
                .map(|contact| BundleContact {
                    name: contact.name.clone(),
                    keys: contact.keys.clone(),
                    current: contact.current,
                    spent: contact.spent.clone(),
                    trust: contact.trust,
                    offered: contact
                        .offered
                        .and_then(|offered| Some((offered.target, index(offered.asker)?))),
                })
                .collect(),
            cuts: snapshot
                .cuts
                .iter()
                .filter(|mark| mark.address == address.id)
                .map(|mark| (mark.key, mark.state))
                .collect(),
        })
        .collect();
    Some(Bundle { addresses })
}

/// Joins `bundle` to a copy of `model`; on an error nothing is taken.
///
/// `labels` names, per bundle address, where its key was stored; it is used only for an
/// address the model does not have. `moved(own, key)` says that the contact of `key` moved
/// away from the own key `own`. New addresses are stopped, new contacts active. A contact
/// added to an address the model had is not accepted: the file may predate its removal.
pub fn merge(
    model: &Model,
    bundle: &Bundle,
    labels: &[Option<KeyLabel>],
    mut next: NextIds,
    moved: impl Fn(PeerKey, PeerKey) -> bool,
) -> Result<Merged, ImportError> {
    let mut merged = model.clone();
    let mut skipped = 0;
    let mut addresses = Vec::new();
    let mut targets: Vec<Option<(AddressId, PeerKey)>> = Vec::with_capacity(bundle.addresses.len());
    for (at, address) in bundle.addresses.iter().enumerate() {
        let key = PeerKey::of(&address.identity);
        let held = merged.addresses().find(|own| own.key() == key);
        let target = if let Some(own) = held {
            Some(own.id())
        } else if merged.raw_contacts().any(|held| held.keys().contains(key)) {
            skipped += 1 + address.contacts.len();
            None
        } else {
            let id = AddressId::new(next.address);
            next.address = next.address.saturating_add(1);
            let key_label = labels.get(at).cloned().flatten();
            merged.apply(Command::AddAddress {
                id,
                label: address.name.clone(),
                key,
                key_label: key_label.ok_or(ImportError::NoLabel)?,
            })?;
            addresses.push(id);
            Some(id)
        };
        targets.push(target.map(|id| (id, key)));
    }

    let mut contacts = Vec::new();
    // Per target, its number of contacts and their keys, kept current while adding.
    let mut held: HashMap<AddressId, (usize, HashSet<PeerKey>)> = HashMap::new();
    for (address, target) in bundle.addresses.iter().zip(&targets) {
        let Some((target, own)) = *target else {
            continue;
        };
        let was_here = model.address(target).is_some();
        let (count, keys) = held.entry(target).or_insert_with(|| {
            let count = merged.contacts_of(target).count();
            (count, keys_of(&merged, target))
        });
        for contact in &address.contacts {
            let kept_out = contact
                .keys
                .iter()
                .any(|&key| merged.is_own_key(key) || keys.contains(&key) || moved(own, key));
            if kept_out {
                skipped += 1;
                continue;
            }
            if *count >= MAX_CONTACTS_PER_ADDRESS {
                return Err(ImportError::Limit);
            }
            if contact.keys.len() > merged.key_limit() {
                let limit = contact.keys.len();
                merged.apply(Command::SetKeyLimit { limit })?;
            }
            let offered = contact.offered.and_then(|(offered, asker)| {
                let asker = targets.get(asker).copied().flatten()?.0;
                (!merged.is_own_key(offered)).then_some(Offered {
                    target: offered,
                    asker,
                })
            });
            let id = ContactId::new(next.contact);
            let conversation = ConversationId::new(next.conversation);
            next.contact = next.contact.saturating_add(1);
            next.conversation = next.conversation.saturating_add(1);
            merged.restore_contact(ContactSnapshot {
                id,
                conversation,
                address: target,
                name: contact.name.clone(),
                keys: contact.keys.clone(),
                current: contact.current,
                trust: match contact.trust {
                    TrustState::Accepted if was_here => TrustState::Pending,
                    trust => trust,
                },
                phase: ContactPhase::Active,
                spent: contact.spent.clone(),
                offered,
            })?;
            contacts.push(id);
            *count += 1;
            keys.extend(contact.keys.iter().copied());
        }
    }

    // Let backs first, so that a cut wins where the two cover one key.
    // The keys of the contacts the model had, per target.
    let mut had: HashMap<AddressId, HashSet<PeerKey>> = HashMap::new();
    for wanted in [CutState::LetBack, CutState::Cut] {
        for (address, target) in bundle.addresses.iter().zip(&targets) {
            let Some((target, _)) = *target else {
                continue;
            };
            let had = had.entry(target).or_insert_with(|| keys_of(model, target));
            for &(key, state) in &address.cuts {
                let known = model.cut_state(target, key).is_some() || had.contains(&key);
                if state != wanted || known {
                    continue;
                }
                merged.apply(match state {
                    CutState::Cut => Command::CutKey {
                        address: target,
                        key,
                    },
                    CutState::LetBack => Command::LetBack {
                        address: target,
                        key,
                    },
                })?;
            }
        }
    }
    // A mark covers every key of a record: no cut the model had is lifted by that.
    for mark in model.cuts().filter(|mark| mark.state == CutState::Cut) {
        merged.apply(Command::CutKey {
            address: mark.address,
            key: mark.key,
        })?;
    }
    merged.check()?;
    Ok(Merged {
        model: merged,
        addresses,
        contacts,
        skipped,
        next,
    })
}

/// Every key of every contact of `address`.
fn keys_of(model: &Model, address: AddressId) -> HashSet<PeerKey> {
    model
        .contacts_of(address)
        .flat_map(|contact| contact.keys().keys().iter().copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::rotation::Admission;

    fn identity(number: u8) -> Identity {
        Identity::from_seed([number; 32])
    }

    fn key(number: u8) -> PeerKey {
        PeerKey::of(&identity(number))
    }

    fn name(text: &str) -> DisplayName {
        DisplayName::new(text).unwrap()
    }

    fn label(number: u8) -> Option<KeyLabel> {
        Some(KeyLabel::new(&format!("key-{number}")).unwrap())
    }

    fn contact(number: u8) -> BundleContact {
        BundleContact {
            name: name("Friend"),
            keys: vec![key(number)],
            current: key(number),
            spent: Vec::new(),
            trust: TrustState::Accepted,
            offered: None,
        }
    }

    fn address(number: u8, contacts: Vec<BundleContact>) -> BundleAddress {
        BundleAddress {
            name: name("Home"),
            identity: identity(number),
            contacts,
            cuts: Vec::new(),
        }
    }

    const NEXT: NextIds = NextIds {
        address: 1,
        contact: 1,
        conversation: 1,
    };

    fn join(model: &Model, addresses: Vec<BundleAddress>) -> Result<Merged, ImportError> {
        let labels: Vec<_> = (0..addresses.len()).map(|at| label(at as u8)).collect();
        merge(model, &Bundle { addresses }, &labels, NEXT, |_, _| false)
    }

    #[test]
    fn a_bundle_into_an_empty_model_and_back_keeps_keys_trust_and_cuts() {
        let mut first = address(1, vec![contact(10), contact(11)]);
        first.contacts[0].keys.push(key(12));
        first.contacts[0].current = key(12);
        first.contacts[0].spent = vec![key(10)];
        first.contacts[0].offered = Some((key(13), 1));
        first.cuts = vec![(key(11), CutState::Cut), (key(14), CutState::LetBack)];
        let merged = join(&Model::empty(), vec![first, address(2, Vec::new())]).unwrap();
        assert_eq!((merged.addresses.len(), merged.contacts.len()), (2, 2));
        assert_eq!(merged.skipped, 0);
        let id = merged.addresses[0];
        assert!(merged.model.is_cut(id, key(11)));
        assert_eq!(merged.model.cut_state(id, key(14)), Some(CutState::LetBack));

        let snapshot = merged.model.snapshot();
        let again = bundle_of(&snapshot, vec![identity(1), identity(2)]).unwrap();
        assert_eq!(again.addresses[0].contacts[0].current, key(12));
        assert_eq!(again.addresses[0].contacts[0].spent, [key(10)]);
        assert_eq!(again.addresses[0].contacts[0].offered, Some((key(13), 1)));
        assert_eq!(again.addresses[0].cuts.len(), 2);
        assert!(bundle_of(&snapshot, vec![identity(1)]).is_none());
    }

    #[test]
    fn what_is_there_is_kept_and_a_conflict_is_skipped() {
        let held = join(&Model::empty(), vec![address(1, vec![contact(10)])])
            .unwrap()
            .model;
        let mut again = address(1, vec![contact(10), contact(1), contact(15)]);
        again.name = name("Other");
        again.contacts[0].name = name("Renamed");
        again.cuts = vec![(key(10), CutState::Cut)];
        let taken = address(10, vec![contact(16)]);
        let labels = [None, label(5)];
        let bundle = Bundle {
            addresses: vec![again, taken],
        };
        let next = NextIds {
            address: 2,
            contact: 2,
            conversation: 2,
        };
        let merged = merge(&held, &bundle, &labels, next, |_, _| false).unwrap();
        // The known contact, the own key, the address that is a contact's key and its contact.
        assert_eq!(merged.skipped, 4);
        assert!(merged.addresses.is_empty());
        assert_eq!(merged.contacts.len(), 1);
        let id = AddressId::new(1);
        assert_eq!(merged.model.address(id).unwrap().label().as_str(), "Home");
        assert!(!merged.model.is_cut(id, key(10)), "a local contact stays");
    }

    #[test]
    fn a_contact_added_to_a_held_address_waits_for_an_accept_and_a_blocked_one_stays() {
        let held = join(&Model::empty(), vec![address(1, vec![contact(10)])])
            .unwrap()
            .model;
        let mut rotated = contact(20);
        rotated.keys.push(key(21));
        rotated.current = key(21);
        rotated.spent = vec![key(20)];
        rotated.offered = Some((key(22), 0));
        let mut blocked = contact(30);
        blocked.trust = TrustState::Blocked;
        let mut waiting = contact(40);
        waiting.trust = TrustState::Pending;
        let bundle = Bundle {
            addresses: vec![
                address(1, vec![rotated, blocked, waiting]),
                address(2, vec![contact(50)]),
            ],
        };
        let next = NextIds {
            address: 2,
            contact: 2,
            conversation: 2,
        };
        let labels = [None, label(2)];
        let merged = merge(&held, &bundle, &labels, next, |_, _| false).unwrap();
        let home = AddressId::new(1);
        let found = |address, number| {
            let mut contacts = merged.model.contacts_of(address);
            contacts.find(|held| held.keys().contains(key(number)))
        };
        let trust = |address, number| found(address, number).unwrap().trust();
        assert_eq!(trust(home, 10), TrustState::Accepted, "not of the file");
        assert_eq!(trust(home, 20), TrustState::Pending);
        assert_eq!(trust(home, 30), TrustState::Blocked);
        assert_eq!(trust(home, 40), TrustState::Pending);
        assert_eq!(trust(merged.addresses[0], 50), TrustState::Accepted);

        let kept = found(home, 20).unwrap();
        assert_eq!(kept.keys().current(), key(21));
        assert_eq!(kept.keys().spent(), [key(20)]);
        assert_eq!(kept.offered().map(|offered| offered.target), Some(key(22)));
        let admitted = Admission::without_view(&merged.model).admitted(home, |_| true);
        assert_eq!(admitted.into_iter().collect::<Vec<_>>(), [key(10)]);
        let snapshot = merged.model.snapshot();
        assert_eq!(Model::from_snapshot(snapshot), Ok(merged.model));
    }

    #[test]
    fn a_key_added_by_the_import_keeps_a_later_contact_out() {
        let mut first = contact(10);
        first.keys.push(key(12));
        // Under one address of the model, listed twice by the file.
        let file = vec![
            address(1, vec![first, contact(12)]),
            address(1, vec![contact(10), contact(11)]),
        ];
        let merged = join(&Model::empty(), file).unwrap();
        assert_eq!((merged.contacts.len(), merged.skipped), (2, 2));
        let home = merged.addresses[0];
        let currents: Vec<_> = merged
            .model
            .contacts_of(home)
            .map(|held| held.keys().current())
            .collect();
        assert_eq!(currents, [key(10), key(11)]);
    }

    #[test]
    fn a_moved_contact_is_skipped_and_a_missing_label_refuses() {
        let bundle = Bundle {
            addresses: vec![address(1, vec![contact(10)])],
        };
        let empty = Model::empty();
        let merged = merge(&empty, &bundle, &[label(0)], NEXT, |_, _| true).unwrap();
        assert_eq!((merged.contacts.len(), merged.skipped), (0, 1));
        let refused = merge(&empty, &bundle, &[None], NEXT, |_, _| false);
        assert_eq!(refused.unwrap_err(), ImportError::NoLabel);
    }

    #[test]
    fn an_invalid_contact_and_a_passed_bound_take_nothing() {
        let mut bad = contact(10);
        bad.current = key(11);
        let refused = join(&Model::empty(), vec![address(1, vec![bad])]);
        assert_eq!(refused.unwrap_err(), ImportError::Invalid);

        let many = |from: u16| {
            let identity = |number: u16| {
                let mut seed = [7; 32];
                seed[..2].copy_from_slice(&number.to_be_bytes());
                PeerKey::of(&Identity::from_seed(seed))
            };
            (from..from + MAX_CONTACTS_PER_ADDRESS as u16 + 1)
                .map(|number| {
                    let mut one = contact(0);
                    one.keys = vec![identity(number)];
                    one.current = one.keys[0];
                    one
                })
                .collect::<Vec<_>>()
        };
        let refused = join(&Model::empty(), vec![address(1, many(0))]);
        assert_eq!(refused.unwrap_err(), ImportError::Limit);

        let addresses = (1..=33).map(|number| address(number, Vec::new()));
        let refused = join(&Model::empty(), addresses.collect());
        assert_eq!(refused.unwrap_err(), ImportError::Limit);
    }
}
