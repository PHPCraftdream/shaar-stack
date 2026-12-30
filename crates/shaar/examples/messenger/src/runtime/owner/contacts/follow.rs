//! The asked side of a key change: a contact said, or its refusal showed, that it may have
//! moved. Its current key is asked; an offered key is checked and saved beside the contact's
//! keys, the move is accepted, and only then the key becomes one of them (see `switch`).
//!
//! Until then the offered key is no key of the contact: no host admits it, no inbound
//! stream is taken for the contact's by it and nothing is sent to it. Saved, it is what a
//! lost answer or a crash is recovered from: the current key is asked again, by the identity
//! that asked before, and the offered one is dialed where the current one does not answer or
//! never greets. Only what the old key itself says drops it, a newer offer of it included.
//!
//! One follow runs per contact. A failed attempt is repeated with the pauses of dialing. With
//! no saved offer it stops after a bounded number of times, and a new signal starts the count
//! again; a saved offer is asked about for as long as the program runs. While the own address
//! is paused or not yet serving a follow waits for it to open.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use shaar::{PeerKey, RotationFailure, SdkError, ServingState, VerifiedRotation};
use tokio::time::Instant;

use super::super::addresses::ending;
use super::super::{Env, Owner};
use crate::bridge::FollowResult;
use crate::core::contacts::{Contact, ContactId, Offered, TrustState};
use crate::core::proto::retry_delay;
use crate::core::rotation::{Progress, RotationId, check_target};
use crate::core::state::{AddressId, Command, RunState};
use crate::runtime::net::Host;

/// Failed attempts in a row after which a follow with no saved offer waits for a new signal,
/// and the user is told of one that has a saved offer.
const MAX_ATTEMPTS: u32 = 10;
/// Most refusals remembered, so that each is told once in a run.
const MAX_REFUSED: usize = 256;
/// Most distinct keys one contact can have tried in a run. A contact that starts its change
/// anew with fresh keys more often than this is refused until the program restarts.
const MAX_TARGETS: usize = 8;

/// The follow of one contact.
struct Follow {
    /// The key to ask: the contact's current one when it was signalled.
    old: PeerKey,
    /// The own address to ask from, when not the contact's: the one that asked for the
    /// saved offer.
    via: Option<AddressId>,
    /// Attempts since the latest signal.
    attempts: u32,
    /// A call, or the save before one, is under way.
    running: bool,
    /// Signalled while it ran: asked once more after it.
    again: bool,
    /// When to try again after a failure.
    due: Option<Instant>,
}

impl Follow {
    fn new(old: PeerKey, via: Option<AddressId>) -> Self {
        Self {
            old,
            via,
            attempts: 0,
            running: false,
            again: false,
            due: None,
        }
    }
}

/// What the owner keeps about the keys it follows.
#[derive(Default)]
pub(in crate::runtime::owner) struct Follows {
    under_way: HashMap<ContactId, Follow>,
    /// The offered keys that were refused.
    refused: HashSet<(ContactId, PeerKey)>,
    /// The distinct keys each contact has had tried.
    targets: HashMap<ContactId, Vec<PeerKey>>,
}

impl Follows {
    /// When the next failed attempt is repeated.
    pub(in crate::runtime::owner) fn next_due(&self) -> Option<Instant> {
        self.under_way
            .values()
            .filter_map(|follow| follow.due)
            .min()
    }

    /// Drops what is kept of a removed contact.
    pub(super) fn forget(&mut self, contact: ContactId) {
        self.under_way.remove(&contact);
        self.targets.remove(&contact);
        self.refused.retain(|&(held, _)| held != contact);
    }
}

/// Whether an attempt may go on now.
enum Turn {
    /// Asked from this own address.
    Now(AddressId),
    /// Once the own address opens.
    Later,
    Never,
}

impl<E: Env> Owner<E> {
    /// The address of `contact` and the rotation, when it has an open offer for the
    /// contact's current key.
    pub(in crate::runtime::owner) fn offering(
        &self,
        contact: ContactId,
    ) -> Option<(AddressId, RotationId)> {
        let found = self.model.contact(contact)?;
        let address = found.address();
        let source = self.model.address(address)?.key();
        let offer = (found.keys().current(), Progress::Offered);
        let mut facts = self.changes.facts().iter();
        let open = facts.find(|rotation| {
            rotation.source == source
                && !rotation.lapsed
                && rotation
                    .groups
                    .iter()
                    .any(|group| group.contacts.contains(&offer))
        })?;
        Some((address, open.id))
    }

    /// `asked`, a key of `contact`, may offer a move. Only the current key is heard: an old
    /// one could pull the contact back to an earlier target.
    pub(in crate::runtime::owner) fn follow(&mut self, contact: ContactId, asked: PeerKey) {
        let found = self.model.contact(contact);
        if found.is_none_or(|found| found.keys().current() != asked) {
            self.trace(|| format!("{contact:?}: a move is signalled by a key that is not current"));
            return;
        }
        self.trace(|| format!("{contact:?}: a move is signalled"));
        let follow = self
            .follows
            .under_way
            .entry(contact)
            .or_insert_with(|| Follow::new(asked, None));
        follow.old = asked;
        follow.via = None;
        if follow.running {
            follow.again = true;
            return;
        }
        follow.attempts = 0;
        self.try_follow(contact);
    }

    /// Goes on with the saved offer of `contact`, unless a follow of it is under way.
    pub(in crate::runtime::owner) fn recover(&mut self, contact: ContactId) {
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let Some(Offered { asker, .. }) = found.offered() else {
            return;
        };
        let old = found.keys().current();
        if self.follows.under_way.contains_key(&contact) {
            return;
        }
        let follow = Follow::new(old, Some(asker));
        self.follows.under_way.insert(contact, follow);
        self.try_follow(contact);
    }

    /// What kept a follow of `contact` waiting may be gone: it goes on.
    pub(super) fn follow_resume(&mut self, contact: ContactId) {
        if self.follows.under_way.contains_key(&contact) {
            self.try_follow(contact);
        } else {
            self.recover(contact);
        }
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

    /// An address opened or resumed: what waited for it goes on, and so do the offers that
    /// were saved.
    pub(in crate::runtime::owner) fn follow_wake(&mut self, address: AddressId) {
        // An offer that could not be asked about may be asked about now.
        self.forget_signals();
        let mut here: Vec<ContactId> = self
            .follows
            .under_way
            .iter()
            .filter(|&(&contact, follow)| {
                let found = self.model.contact(contact);
                follow.via == Some(address) || found.is_some_and(|found| found.address() == address)
            })
            .map(|(&contact, _)| contact)
            .collect();
        let saved = self.model.raw_contacts().filter(|found| {
            found
                .offered()
                .is_some_and(|offered| offered.asker == address || found.address() == address)
        });
        here.extend(saved.map(Contact::id));
        here.sort_unstable();
        here.dedup();
        for contact in here {
            self.follow_resume(contact);
        }
    }

    /// Whether the user removed `contact`, or the key it offers, from its address.
    pub(super) fn retired(&self, contact: &Contact) -> bool {
        let offered = contact.offered().map(|offered| offered.target);
        let mut keys = contact.keys().keys().iter().copied().chain(offered);
        keys.any(|key| self.model.is_cut(contact.address(), key))
    }

    /// Whether `address` is up and may be used by itself.
    fn serves(&self, address: AddressId) -> bool {
        self.model.address(address).is_some_and(|own| {
            own.wanted() == RunState::Running && own.serving() == ServingState::Serving
        }) && self.lifecycle.hosts.contains_key(&address)
    }

    fn turn(&self, contact: ContactId, old: PeerKey, via: Option<AddressId>) -> Turn {
        let Some(found) = self.model.contact(contact) else {
            return Turn::Never;
        };
        if self.changes.stopped
            || !self.can_save()
            || found.trust() != TrustState::Accepted
            || found.keys().current() != old
            || self.retired(found)
        {
            return Turn::Never;
        }
        let from = via
            .filter(|&asker| self.serves(asker))
            .unwrap_or_else(|| found.address());
        let Some(own) = self.model.address(from) else {
            return Turn::Never;
        };
        if own.wanted() == RunState::Stopped {
            Turn::Never
        } else if self.serves(from) && !self.contacts.awaits_save(contact) {
            Turn::Now(from)
        } else {
            Turn::Later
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
        let (old, via) = (follow.old, follow.via);
        let from = match self.turn(contact, old, via) {
            Turn::Now(from) => from,
            Turn::Later => return self.trace(|| format!("{contact:?}: the question waits")),
            Turn::Never => {
                self.trace(|| format!("{contact:?}: the question is given up"));
                return self.drop_follow(contact);
            }
        };
        let Some(host) = self.lifecycle.hosts.get(&from).cloned() else {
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
                owner.asked(contact, old, from, asked);
                owner.join_if_idle(from);
            },
        );
    }

    /// The old key answered. What it offers is saved first.
    fn asked(
        &mut self,
        contact: ContactId,
        old: PeerKey,
        from: AddressId,
        asked: Result<Option<VerifiedRotation>, SdkError>,
    ) {
        self.trace(|| {
            let answer = match &asked {
                Ok(Some(_)) => "an offer".to_owned(),
                Ok(None) => "no offer".to_owned(),
                Err(error) => format!("error: {error}"),
            };
            format!("{contact:?}: asked from {from:?}, answer: {answer}")
        });
        let offer = match asked {
            Ok(Some(offer)) => offer,
            Ok(None) => {
                // The one that offered has nothing for who asked before: it is over.
                let saved = self.model.contact(contact).and_then(Contact::offered);
                if saved.is_some_and(|offered| offered.asker == from) {
                    self.drop_offer(contact, true);
                }
                return self.follow_over(contact);
            }
            Err(_) => return self.follow_failed(contact),
        };
        match self.turn(contact, old, Some(from)) {
            Turn::Now(_) => {}
            Turn::Later => return self.follow_waits(contact),
            Turn::Never => return self.follow_over(contact),
        }
        if !self.keep_offer(contact, old, from, offer.target()) {
            return self.follow_over(contact);
        }
        self.after_durable(self.revision, move |owner: &mut Self, saved| {
            if saved {
                // The retry is asked by who asked before, unless a newer signal has come since:
                // that one was for the present identity.
                let follow = owner.follows.under_way.get_mut(&contact);
                if let Some(follow) = follow.filter(|follow| !follow.again) {
                    follow.via = Some(from);
                }
                owner.accept_offer(contact, old, from, offer);
            } else {
                owner.follow_over(contact);
            }
        });
    }

    /// Checks the offered key and saves it beside the contact's keys; `false` when it is not
    /// to be followed.
    fn keep_offer(
        &mut self,
        contact: ContactId,
        old: PeerKey,
        from: AddressId,
        target: PeerKey,
    ) -> bool {
        // A refused key replaces the saved offer all the same: the old key offers it now.
        if check_target(&self.model, old, target).is_err() {
            self.drop_offer(contact, false);
            self.tell_once(contact, target, FollowResult::RefusedOtherContact);
            return false;
        }
        let Some(address) = self.model.contact(contact).map(Contact::address) else {
            return false;
        };
        let tried = self.follows.targets.entry(contact).or_default();
        let known = tried.contains(&target);
        if self.model.is_cut(address, target) || (!known && tried.len() >= MAX_TARGETS) {
            self.drop_offer(contact, false);
            self.tell_once(contact, target, FollowResult::Failed);
            return false;
        }
        if !known {
            tried.push(target);
        }
        let offered = Some(Offered {
            target,
            asker: from,
        });
        match self.model.apply(Command::SetOffered { contact, offered }) {
            Ok(changes) => {
                if !changes.is_empty() {
                    self.commit();
                }
                true
            }
            Err(error) => {
                self.output.error((&error).into());
                false
            }
        }
    }

    /// The offer is saved: the move is accepted by the identity that asked, which the offer
    /// names, also when the contact has moved since.
    fn accept_offer(
        &mut self,
        contact: ContactId,
        old: PeerKey,
        from: AddressId,
        offer: VerifiedRotation,
    ) {
        match self.turn(contact, old, Some(from)) {
            Turn::Now(_) => {}
            Turn::Later => return self.follow_waits(contact),
            Turn::Never => return self.follow_over(contact),
        }
        let target = offer.target();
        let saved = self.model.contact(contact).and_then(Contact::offered);
        if saved.is_none_or(|offered| offered.target != target) {
            return self.follow_over(contact);
        }
        let Some(host) = self.lifecycle.hosts.get(&from).cloned() else {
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
                owner.move_answered(contact, target, accepted);
                owner.join_if_idle(from);
            },
        );
    }

    fn move_answered(
        &mut self,
        contact: ContactId,
        target: PeerKey,
        accepted: Result<(), SdkError>,
    ) {
        self.trace(|| match &accepted {
            Ok(()) => format!("{contact:?}: the acceptance is confirmed"),
            Err(error) => format!("{contact:?}: the acceptance failed: {error}"),
        });
        match accepted {
            Ok(()) => {
                self.promote(contact, target);
                self.follow_over(contact);
            }
            // The old key says there is nothing to accept: the offer is over.
            Err(SdkError::Rotation(
                RotationFailure::NoRotation | RotationFailure::WindowClosed,
            )) => {
                self.drop_offer(contact, true);
                self.follow_over(contact);
            }
            // The target's side, which says nothing of an acceptance sent before: the offer
            // stays.
            Err(SdkError::Rotation(RotationFailure::TargetDenied)) => {
                self.tell_once(contact, target, FollowResult::Failed);
                self.follow_failed(contact);
                self.probe_saved_offer(contact);
            }
            Err(_) => {
                self.follow_failed(contact);
                self.probe_saved_offer(contact);
            }
        }
    }

    /// Drops the saved offer of `contact`, and says so when `told`. For what the old key
    /// itself says, or a newer offer of it: no error on the way ends an offer.
    pub(super) fn drop_offer(&mut self, contact: ContactId, told: bool) {
        let found = self.model.contact(contact);
        let Some(address) = found
            .filter(|found| found.offered().is_some())
            .map(Contact::address)
        else {
            return;
        };
        let command = Command::SetOffered {
            contact,
            offered: None,
        };
        if self.model.apply(command).is_ok() {
            self.commit();
        }
        if told {
            self.output.followed(address, contact, FollowResult::Failed);
        }
    }

    /// Tells the user of an offered key that is not taken, once a run.
    pub(super) fn tell_once(&mut self, contact: ContactId, target: PeerKey, result: FollowResult) {
        if self.follows.refused.contains(&(contact, target)) {
            return;
        }
        if self.follows.refused.len() < MAX_REFUSED {
            self.follows.refused.insert((contact, target));
        }
        if let Some(address) = self.model.contact(contact).map(Contact::address) {
            self.output.followed(address, contact, result);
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
        let attempts = follow.attempts;
        let saved = self.model.contact(contact).and_then(Contact::offered);
        let target = saved.map(|offered| offered.target);
        if attempts >= MAX_ATTEMPTS
            && let Some(target) = target
        {
            self.tell_once(contact, target, FollowResult::Failed);
        }
        let pause = next_attempt(attempts, target.is_some());
        self.trace(|| {
            let saved = target.is_some();
            format!(
                "{contact:?}: attempt {attempts} failed, offer saved={saved}, next in {pause:?}"
            )
        });
        let Some(pause) = pause else {
            return self.drop_follow(contact);
        };
        if let Some(follow) = self.follows.under_way.get_mut(&contact) {
            follow.due = Some(Instant::now() + pause);
        }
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

/// The pause before the attempt that follows `attempts` failed ones; `None` when only a new
/// signal tries again. A saved offer is asked about for as long as the program runs: the other
/// side may have moved this contact already, and then nothing else brings it here.
fn next_attempt(attempts: u32, saved_offer: bool) -> Option<Duration> {
    (saved_offer || attempts < MAX_ATTEMPTS).then(|| retry_delay(attempts.saturating_sub(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::proto::{RETRY_FIRST, RETRY_MAX};

    #[test]
    fn a_saved_offer_is_still_asked_about_after_the_retries_are_spent() {
        assert_eq!(next_attempt(1, false), Some(RETRY_FIRST));
        assert_eq!(next_attempt(MAX_ATTEMPTS - 1, false), Some(RETRY_MAX));
        assert_eq!(next_attempt(MAX_ATTEMPTS, false), None);
        assert_eq!(next_attempt(MAX_ATTEMPTS, true), Some(RETRY_MAX));
        assert_eq!(next_attempt(u32::MAX, true), Some(RETRY_MAX));
    }
}
