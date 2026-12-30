//! How the keys of a contact change: an offered key becomes the current one once the move to
//! it stands, and the keys the contact had before go once the current one has proven itself
//! with a session.
//!
//! A move stands when the old key confirms the acceptance, or, where that word was lost,
//! when a session under the offered key is greeted: the other side greets from it only once
//! it has moved us there. That a stream to the offered key opens proves nothing, since its
//! host admits us as soon as the move is offered.
//!
//! A former key that a rotation of ours knows the contact by stays on the record, spent:
//! neither admitted nor dialed. No cut mark changes here.

use std::collections::BTreeSet;

use shaar::PeerKey;

use super::super::{Env, Owner};
use crate::bridge::{ErrorCode, FollowResult};
use crate::core::contacts::{Contact, ContactId, TrustState};
use crate::core::rotation::{Progress, check_target, key_to_evict};
use crate::core::state::{Command, RunState};

impl<E: Env> Owner<E> {
    /// The offered key of `contact` when it may be dialed now: not cut, and still nobody
    /// else's.
    pub(in crate::runtime::owner) fn offered_to_try(&self, contact: ContactId) -> Option<PeerKey> {
        let found = self.model.contact(contact)?;
        let target = found.offered()?.target;
        let free = check_target(&self.model, found.keys().current(), target).is_ok();
        (free && !self.retired(found)).then_some(target)
    }

    /// What a walk of `contact` dials, in order: its keys that are not spent, the current one
    /// first, then the one it offers, which is so tried only where every other fails.
    pub(in crate::runtime::owner) fn walk_order(&self, contact: ContactId) -> Vec<PeerKey> {
        let Some(found) = self.model.contact(contact) else {
            return Vec::new();
        };
        let mut order = found.keys().dial_order();
        if let Some(target) = self.offered_to_try(contact)
            && !order.contains(&target)
        {
            order.push(target);
        }
        order
    }

    /// A session under `greeted` was greeted. When that is the offered key, the move stands.
    pub(in crate::runtime::owner) fn take_offered(&mut self, contact: ContactId, greeted: PeerKey) {
        let saved = self.model.contact(contact).and_then(Contact::offered);
        if saved.is_some_and(|offered| offered.target == greeted) {
            self.promote(contact, greeted);
        }
    }

    /// The move to `target` stands: it becomes a key of the contact and the current one. The
    /// contact and the address are looked at as they are now.
    pub(super) fn promote(&mut self, contact: ContactId, target: PeerKey) {
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let (address, current) = (found.address(), found.keys().current());
        if !self.can_save() || found.trust() != TrustState::Accepted || self.retired(found) {
            return;
        }
        if current == target {
            return self.drop_offer(contact, false);
        }
        // Someone else's by now: the offer stays, should that change.
        if check_target(&self.model, current, target).is_err() {
            return self.tell_once(contact, target, FollowResult::RefusedOtherContact);
        }
        if !self.hold_key(contact, target) {
            return;
        }
        for command in [
            Command::SetCurrentKey {
                contact,
                key: target,
            },
            Command::SetOffered {
                contact,
                offered: None,
            },
        ] {
            if let Err(error) = self.model.apply(command) {
                self.output.error((&error).into());
            }
        }
        self.commit();
        self.output.contacts.insert(address);
        self.output
            .followed(address, contact, FollowResult::Followed);
        self.trace(|| format!("{contact:?}: goes by its offered key from now on"));
        // A move offered to this contact is offered anew, to its new key.
        self.rotations_changed();
        self.after_durable(self.revision, move |owner: &mut Self, saved| {
            if saved {
                owner.switched(contact, target);
            }
        });
    }

    /// Makes `key` one of the contact's keys, at the cost of one it does not need when the
    /// record is full.
    fn hold_key(&mut self, contact: ContactId, key: PeerKey) -> bool {
        let Some(record) = self.model.contact(contact) else {
            return false;
        };
        if record.keys().contains(key) {
            return true;
        }
        let (address, current) = (record.address(), record.keys().current());
        let facts = self.changes.facts();
        let Ok(evicted) = key_to_evict(&self.model, facts, record, current, key) else {
            self.output.error(ErrorCode::LimitExceeded);
            return false;
        };
        if let Some(evicted) = evicted {
            let remove = Command::RemoveKey {
                contact,
                key: evicted,
            };
            if self.model.apply(remove).is_ok() {
                self.shut_out(address, &[evicted]);
            }
        }
        match self.model.apply(Command::AddKey { contact, key }) {
            Ok(_) => true,
            Err(error) => {
                self.output.error((&error).into());
                false
            }
        }
    }

    /// The switch is saved: the host admits the new key, and what still goes by another one
    /// ends.
    fn switched(&mut self, contact: ContactId, target: PeerKey) {
        let found = self.model.contact(contact);
        let Some(address) = found
            .filter(|found| found.keys().current() == target)
            .map(Contact::address)
        else {
            return;
        };
        if self.saved_keys(address).contains(&target) {
            self.let_in(address, &[target]);
        }
        self.sync_hosts();
        let own = self.model.address(address);
        let dial = own.is_some_and(|own| own.wanted() == RunState::Running);
        // A session by the new key is not greeted again, so a further move that it has
        // already told of is asked about now.
        if self.switch_talk(contact, target, dial) {
            self.follow(contact, target);
        }
    }

    /// A session of `contact` by `peer` was greeted. By its current key, the contact has
    /// proven that one: the keys it had before are neither admitted nor dialed from now on.
    pub(in crate::runtime::owner) fn key_proven(&mut self, contact: ContactId, peer: PeerKey) {
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let keys = found.keys();
        if !self.can_save() || keys.current() != peer || keys.live().nth(1).is_none() {
            return;
        }
        let address = found.address();
        if let Err(error) = self.model.apply(Command::SpendKeys { contact }) {
            return self.output.error((&error).into());
        }
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let spent = found.keys().spent().to_vec();
        // A journal that was lost may yet know the contact by any of them: all stay.
        if self.changes.open() || !self.model.expects_rotations() {
            self.read_rotations();
            let entries = self
                .changes
                .facts()
                .iter()
                .flat_map(|rotation| &rotation.groups)
                .flat_map(|group| &group.contacts);
            let named: BTreeSet<PeerKey> = entries
                .filter(|(_, progress)| {
                    !matches!(progress, Progress::WindowClosed | Progress::Cancelled)
                })
                .map(|&(key, _)| key)
                .collect();
            // A change that is starting may name the contact by one of them.
            if self.changes.start.is_none() {
                for &key in spent.iter().filter(|key| !named.contains(key)) {
                    if let Err(error) = self.model.apply(Command::RemoveKey { contact, key }) {
                        self.output.error((&error).into());
                    }
                }
            }
        }
        self.commit();
        self.shut_out(address, &spent);
        self.sync_hosts();
    }
}
