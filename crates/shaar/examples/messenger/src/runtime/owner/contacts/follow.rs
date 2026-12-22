//! The asked side of a key change: a contact said, or its refusal showed, that it may have
//! moved. Its current key is asked; an offered key is checked, added and saved, the move is
//! accepted, and only then the key becomes the current one.
//!
//! Every step that fails leaves the contact reachable: the old key stays current until the
//! acceptance is answered, and the added key is dialed after it. One follow runs per
//! contact. A failed attempt is repeated with the pauses of dialing, a bounded number of
//! times; a new signal starts the count again. While the own address is paused or not yet
//! serving a follow waits for it to open.

use std::collections::{HashMap, HashSet};

use shaar::{PeerKey, RotationFailure, SdkError, ServingState, VerifiedRotation};
use tokio::time::Instant;

use super::super::addresses::ending;
use super::super::{Env, Owner};
use crate::bridge::{ErrorCode, FollowResult};
use crate::core::contacts::{Contact, ContactId, TrustState};
use crate::core::proto::retry_delay;
use crate::core::rotation::{Progress, check_target, key_to_evict};
use crate::core::state::{AddressId, Command, RunState};
use crate::runtime::net::Host;

/// Failed attempts in a row after which only a new signal tries again.
const MAX_ATTEMPTS: u32 = 10;
/// Most refusals remembered, so that each is told once in a run.
const MAX_REFUSED: usize = 256;

/// The follow of one contact.
struct Follow {
    /// The key to ask: the contact's current one when it was signalled.
    old: PeerKey,
    /// Attempts since the latest signal.
    attempts: u32,
    /// A call, or the save before one, is under way.
    running: bool,
    /// Signalled while it ran: asked once more after it.
    again: bool,
    /// When to try again after a failure.
    due: Option<Instant>,
}

/// What the owner keeps about the keys it follows.
#[derive(Default)]
pub(in crate::runtime::owner) struct Follows {
    under_way: HashMap<ContactId, Follow>,
    /// The offered keys that were refused.
    refused: HashSet<(ContactId, PeerKey)>,
}

impl Follows {
    /// When the next failed attempt is repeated.
    pub(in crate::runtime::owner) fn next_due(&self) -> Option<Instant> {
        self.under_way
            .values()
            .filter_map(|follow| follow.due)
            .min()
    }
}

/// Whether an attempt may go on now.
enum Turn {
    Now(AddressId),
    /// Once the own address opens.
    Later,
    Never,
}

impl<E: Env> Owner<E> {
    /// The address of `contact`, when it has an open offer for the contact's current key.
    pub(in crate::runtime::owner) fn offering(&self, contact: ContactId) -> Option<AddressId> {
        let found = self.model.contact(contact)?;
        let address = found.address();
        let source = self.model.address(address)?.key();
        let offer = (found.keys().current(), Progress::Offered);
        let mut facts = self.changes.facts().iter();
        let open = facts.any(|rotation| {
            rotation.source == source
                && !rotation.lapsed
                && rotation
                    .groups
                    .iter()
                    .any(|group| group.contacts.contains(&offer))
        });
        open.then_some(address)
    }

    /// `asked`, a key of `contact`, may offer a move. Only the current key is heard: an old
    /// one could pull the contact back to an earlier target.
    pub(in crate::runtime::owner) fn follow(&mut self, contact: ContactId, asked: PeerKey) {
        let found = self.model.contact(contact);
        if found.is_none_or(|found| found.keys().current() != asked) {
            return;
        }
        let follow = self.follows.under_way.entry(contact).or_insert(Follow {
            old: asked,
            attempts: 0,
            running: false,
            again: false,
            due: None,
        });
        follow.old = asked;
        if follow.running {
            follow.again = true;
            return;
        }
        follow.attempts = 0;
        self.try_follow(contact);
    }

    /// The time of `Follows::next_due` has come.
    pub(in crate::runtime::owner) fn on_follow_due(&mut self) {
        let now = Instant::now();
        let due: Vec<ContactId> = self
            .follows
            .under_way
            .iter()
            .filter(|(_, follow)| follow.due.is_some_and(|due| due <= now))
            .map(|(&contact, _)| contact)
            .collect();
        for contact in due {
            self.try_follow(contact);
        }
    }

    /// An address opened or resumed: what waited for it goes on.
    pub(in crate::runtime::owner) fn follow_wake(&mut self, address: AddressId) {
        let here: Vec<ContactId> = self
            .follows
            .under_way
            .keys()
            .copied()
            .filter(|&contact| {
                let found = self.model.contact(contact);
                found.is_some_and(|found| found.address() == address)
            })
            .collect();
        for contact in here {
            self.try_follow(contact);
        }
    }

    fn turn(&self, contact: ContactId, old: PeerKey) -> Turn {
        let Some(found) = self.model.contact(contact) else {
            return Turn::Never;
        };
        if self.changes.stopped
            || !self.can_save()
            || found.trust() != TrustState::Accepted
            || found.keys().current() != old
        {
            return Turn::Never;
        }
        let address = found.address();
        let Some(own) = self.model.address(address) else {
            return Turn::Never;
        };
        let open = own.wanted() == RunState::Running
            && own.serving() == ServingState::Serving
            && self.lifecycle.hosts.contains_key(&address)
            && !self.contacts.awaits_save(contact);
        match own.wanted() {
            RunState::Stopped => Turn::Never,
            _ if open => Turn::Now(address),
            _ => Turn::Later,
        }
    }

    /// Asks the current key, when that may be done now.
    fn try_follow(&mut self, contact: ContactId) {
        let Some(follow) = self.follows.under_way.get_mut(&contact) else {
            return;
        };
        if follow.running {
            return;
        }
        follow.due = None;
        follow.again = false;
        let old = follow.old;
        let address = match self.turn(contact, old) {
            Turn::Now(address) => address,
            Turn::Later => return,
            Turn::Never => return self.drop_follow(contact),
        };
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return;
        };
        if let Some(follow) = self.follows.under_way.get_mut(&contact) {
            follow.running = true;
            follow.attempts += 1;
        }
        let status = host.status();
        self.spawn_or(
            async move {
                let asked = tokio::select! {
                    biased;
                    () = ending(status) => Err(SdkError::Closed),
                    asked = host.ask(old) => asked,
                };
                drop(host);
                asked
            },
            || Err(SdkError::Closed),
            move |owner: &mut Self, asked| {
                owner.asked(contact, old, address, asked);
                owner.join_if_idle(address);
            },
        );
    }

    /// The old key answered. What it offers is added to the contact and saved first.
    fn asked(
        &mut self,
        contact: ContactId,
        old: PeerKey,
        address: AddressId,
        asked: Result<Option<VerifiedRotation>, SdkError>,
    ) {
        let offer = match asked {
            Ok(Some(offer)) => offer,
            Ok(None) => return self.follow_over(contact),
            Err(_) => return self.follow_failed(contact),
        };
        match self.turn(contact, old) {
            Turn::Now(_) => {}
            Turn::Later => return self.follow_waits(contact),
            Turn::Never => return self.follow_over(contact),
        }
        if !self.add_target(contact, old, offer.target()) {
            return self.follow_over(contact);
        }
        self.after_durable(self.revision, move |owner: &mut Self, saved| {
            if saved {
                owner.target_saved(contact, old, address, offer);
            } else {
                owner.follow_over(contact);
            }
        });
    }

    /// Checks the offered key against the model as it is now and adds it to the contact;
    /// `false` when it is not to be followed.
    fn add_target(&mut self, contact: ContactId, old: PeerKey, target: PeerKey) -> bool {
        if check_target(&self.model, old, target).is_err() {
            self.refuse_target(contact, target);
            return false;
        }
        let Some(record) = self.model.contact(contact) else {
            return false;
        };
        if record.keys().contains(target) {
            return true;
        }
        let address = record.address();
        let facts = self.changes.facts();
        let Ok(evicted) = key_to_evict(&self.model, facts, record, old, target) else {
            self.output.error(ErrorCode::LimitExceeded);
            return false;
        };
        let mut changed = false;
        if let Some(key) = evicted
            && self
                .model
                .apply(Command::RemoveKey { contact, key })
                .is_ok()
        {
            changed = true;
            self.shut_out(address, &[key]);
        }
        let added = self.model.apply(Command::AddKey {
            contact,
            key: target,
        });
        if changed || added.is_ok() {
            self.commit();
        }
        match added {
            Ok(_) => {
                self.rotations_changed();
                true
            }
            Err(error) => {
                self.output.error((&error).into());
                false
            }
        }
    }

    /// The added key is saved: the host admits it, and the move is accepted by the identity
    /// that asked, which the offer names, also when the contact has moved since.
    fn target_saved(
        &mut self,
        contact: ContactId,
        old: PeerKey,
        address: AddressId,
        offer: VerifiedRotation,
    ) {
        match self.turn(contact, old) {
            Turn::Now(_) => {}
            Turn::Later => return self.follow_waits(contact),
            Turn::Never => return self.follow_over(contact),
        }
        let target = offer.target();
        let Some(here) = self.model.contact(contact).map(Contact::address) else {
            return self.follow_over(contact);
        };
        if self.saved_keys(here).contains(&target) {
            self.let_in(here, &[target]);
        }
        self.sync_hosts();
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return self.follow_failed(contact);
        };
        let status = host.status();
        self.spawn_or(
            async move {
                let accepted = tokio::select! {
                    biased;
                    () = ending(status) => Err(SdkError::Closed),
                    accepted = host.accept(offer) => accepted,
                };
                drop(host);
                accepted
            },
            || Err(SdkError::Closed),
            move |owner: &mut Self, accepted| {
                owner.move_answered(contact, old, target, accepted);
                owner.join_if_idle(address);
            },
        );
    }

    fn move_answered(
        &mut self,
        contact: ContactId,
        old: PeerKey,
        target: PeerKey,
        accepted: Result<(), SdkError>,
    ) {
        match accepted {
            Ok(()) => self.switch_key(contact, old, target),
            // There is nothing to accept any more.
            Err(SdkError::Rotation(
                RotationFailure::NoRotation
                | RotationFailure::WindowClosed
                | RotationFailure::OtherKeys,
            )) => self.follow_over(contact),
            Err(_) => self.follow_failed(contact),
        }
    }

    /// The move is accepted: the target becomes the current key.
    fn switch_key(&mut self, contact: ContactId, old: PeerKey, target: PeerKey) {
        let found = self
            .model
            .contact(contact)
            .filter(|found| found.keys().current() == old && found.keys().contains(target));
        let Some(address) = found.map(Contact::address) else {
            return self.follow_over(contact);
        };
        let command = Command::SetCurrentKey {
            contact,
            key: target,
        };
        if let Err(error) = self.model.apply(command) {
            self.output.error((&error).into());
            return self.follow_over(contact);
        }
        self.commit();
        self.output.contacts.insert(address);
        self.output
            .followed(address, contact, FollowResult::Followed);
        let own = self.model.address(address);
        let dial = own.is_some_and(|own| own.wanted() == RunState::Running);
        // A session by the new key is not greeted again, so a further move that it has
        // already told of is asked about now.
        if self.switch_talk(contact, target, dial)
            && let Some(follow) = self.follows.under_way.get_mut(&contact)
        {
            follow.old = target;
            follow.again = true;
        }
        // A move offered to this contact is offered anew, to its new key.
        self.rotations_changed();
        self.follow_over(contact);
    }

    /// The offered key is someone else's: nothing changes, and the user is told once.
    fn refuse_target(&mut self, contact: ContactId, target: PeerKey) {
        if self.follows.refused.contains(&(contact, target)) {
            return;
        }
        if self.follows.refused.len() < MAX_REFUSED {
            self.follows.refused.insert((contact, target));
        }
        if let Some(address) = self.model.contact(contact).map(Contact::address) {
            self.output
                .followed(address, contact, FollowResult::RefusedOtherContact);
        }
    }

    /// An attempt failed: repeated at once if signalled meanwhile, else after a pause.
    fn follow_failed(&mut self, contact: ContactId) {
        let Some(follow) = self.follows.under_way.get_mut(&contact) else {
            return;
        };
        follow.running = false;
        if follow.again {
            follow.attempts = 0;
            return self.try_follow(contact);
        }
        if follow.attempts >= MAX_ATTEMPTS {
            return self.drop_follow(contact);
        }
        follow.due = Some(Instant::now() + retry_delay(follow.attempts.saturating_sub(1)));
    }

    /// Nothing is left to do, unless signalled meanwhile.
    fn follow_over(&mut self, contact: ContactId) {
        let Some(follow) = self.follows.under_way.get_mut(&contact) else {
            return;
        };
        follow.running = false;
        if !follow.again {
            return self.drop_follow(contact);
        }
        follow.attempts = 0;
        self.try_follow(contact);
    }

    /// The own address closed meanwhile: its opening goes on with the follow.
    fn follow_waits(&mut self, contact: ContactId) {
        if let Some(follow) = self.follows.under_way.get_mut(&contact) {
            follow.running = false;
        }
    }

    fn drop_follow(&mut self, contact: ContactId) {
        self.follows.under_way.remove(&contact);
    }
}
