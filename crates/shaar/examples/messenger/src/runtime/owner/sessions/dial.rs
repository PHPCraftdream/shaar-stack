//! When a contact is dialed.
//!
//! A trigger dials at once: an accept, an opened conversation, a new text, an address that
//! came up or resumed. After an attempt that failed or a session that ended, nothing dials
//! the contact sooner than `RETRY_FIRST`; a trigger inside that time dials when it is over.
//! An act of the user made while the attempt that then failed was running dials then too;
//! other triggers of that time were answered by the attempt.
//!
//! By itself a contact is dialed again while texts wait: after a failure with a delay that
//! doubles up to `RETRY_MAX`, until the peer has said Hello; after a refusal, which a
//! paused peer gives too, at `RETRY_MAX`; after a peer that broke the protocol with a delay
//! that grows with each such end, Hello or not. A dial that could never work is not
//! retried. A session that was lost is dialed once more, whether or not texts wait; one the
//! peer ended with a goodbye was its own choice, and only waiting texts dial it again unless
//! a saved offer can be probed.
//!
//! So both ends may be idle although a session was wanted, as when a peer's new stream was
//! dropped for a dead one that then timed out. The side that held the dead one dials once
//! when it notices; waiting texts are retried; opening the conversation or sending dials;
//! and so does an address that comes up.
//!
//! A quiet session stays: the SDK's transport pings each path every 1.5 seconds and gives a
//! connection up only after 5 seconds without an answer. So a session ends when its peer or
//! the path is gone, not for being idle, and quiet contacts are not dialed again and again.
//!
//! An address the user has paused dials nobody by itself: only the user's own acts, and
//! the retries of waiting texts.
//!
//! An address runs at most `MAX_WALKS` walks and holds at most `MAX_LANES` dialed keys.
//! Contacts beyond that wait in line, first come first served, but one the user asks for
//! goes to the head, and one with a waiting text for a lane goes ahead of those that have
//! neither. An address that comes up dials every contact with waiting texts and at
//! most `WAKE_QUIET` others. When the keys are all held and a text waits, the dialed session
//! that has been idle longest, at least `EVICT_AFTER`, says goodbye. It had nothing to send,
//! so it does not line up again: the lanes move only as far as texts ask for them.

use std::time::Duration;

use shaar::network::{ForwardError, NetworkError};
use shaar::{PeerError, PeerKey, SdkError, ServingState};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::limits::{EVICT_AFTER, RETRY_FIRST, RETRY_MAX, WAKE_QUIET, retry_delay};
use super::state::{Dial, Wired};
use super::{Env, Owner, StreamOf};
use crate::bridge::ErrorCode;
use crate::core::contacts::{Contact, ContactId, TrustState};
use crate::core::proto::{Connected, Dialer, FailedDial, Halt, WalkError, connect_contact};
use crate::core::state::{AddressId, RunState};

impl<E: Env> Owner<E> {
    /// The user acts: an accept, an opened conversation, a new text. A contact in line goes
    /// to its head, and a failure of the dial under way does not lose the act.
    pub(in crate::runtime::owner) fn wake_talk(&mut self, contact: ContactId) {
        if let Some(address) = self.reachable(contact)
            && self.sessions.live(contact).is_none()
        {
            self.sessions.talk(contact, address).asked = true;
        }
        self.rouse(contact);
        // Ahead of all who wait, at the act itself and not at a later look.
        self.sessions.put_first(contact);
    }

    /// Dials a contact now, or when its pause is over. A live session needs nothing.
    pub(super) fn rouse(&mut self, contact: ContactId) {
        let Some(address) = self.idle_for_dial(contact) else {
            return;
        };
        let now = Instant::now();
        let talk = self.sessions.talk(contact, address);
        if let Some(floor) = talk.not_before.filter(|floor| *floor > now) {
            // Not sooner, and then also with nothing to send.
            talk.wanted = true;
            let due = talk.due.map_or(floor, |due| due.min(floor));
            self.sessions.set_due(contact, Some(due));
            return;
        }
        self.dial(contact, address);
    }

    /// The user paused the address: what would dial by itself is called off, a walk under
    /// way too. Waiting texts keep their walks, retries and places in line.
    pub(in crate::runtime::owner) fn calm_address(&mut self, address: AddressId) {
        let talks = self.sessions.talks.iter();
        let here: Vec<ContactId> = talks
            .filter(|(_, talk)| talk.address == address)
            .map(|(&contact, _)| contact)
            .collect();
        for contact in here {
            let waits = self.pending_texts(contact).next().is_some();
            if !waits {
                self.sessions.unqueue(contact);
            }
            if let Some(talk) = self.sessions.talks.get_mut(&contact) {
                talk.wanted = false;
                talk.again = false;
                talk.asked = false;
                if !waits {
                    talk.cancel_walk();
                }
            }
        }
    }

    /// An address may be open now: the contacts with waiting texts may have to be dialed,
    /// and some of the others.
    pub(in crate::runtime::owner) fn wake_address(&mut self, address: AddressId) {
        let accepted = self
            .model
            .contacts_of(address)
            .filter(|found| found.trust() == TrustState::Accepted)
            .map(Contact::id);
        let (waiting, quiet): (Vec<ContactId>, Vec<ContactId>) =
            accepted.partition(|&contact| self.pending_texts(contact).next().is_some());
        for contact in waiting {
            self.rouse(contact);
        }
        for contact in quiet.into_iter().take(WAKE_QUIET) {
            self.rouse(contact);
        }
        self.follow_wake(address);
    }

    /// The time of `SessionsState::next_due` has come.
    pub(in crate::runtime::owner) fn on_due(&mut self) {
        let now = Instant::now();
        while self.sessions.next_due().is_some_and(|due| due <= now) {
            let Some((_, contact)) = self.sessions.dues.pop_first() else {
                break;
            };
            let talk = self.sessions.talks.get_mut(&contact);
            let wanted = talk.is_some_and(|talk| {
                talk.due = None;
                std::mem::take(&mut talk.wanted)
            });
            if (wanted || self.pending_texts(contact).next().is_some())
                && let Some(address) = self.idle_for_dial(contact)
            {
                self.dial(contact, address);
            }
        }
    }

    /// The address of a contact that may have a session now: accepted and saved so, not cut
    /// from it, on a host that is not stopping.
    pub(super) fn reachable(&self, contact: ContactId) -> Option<AddressId> {
        if self.sessions.stopped {
            return None;
        }
        let found = self.model.contact(contact)?;
        let address = found.address();
        let mut keys = found.keys().keys().iter();
        (found.trust() == TrustState::Accepted
            && !keys.any(|&key| self.model.is_cut(address, key))
            && !self.contacts.awaits_save(contact)
            && self.lifecycle.hosts.contains_key(&address))
        .then_some(address)
    }

    /// Whether an address is open for dialing. A start in flight shows as `Starting` until
    /// its host opens or stays paused; any pause after that leaves the address open.
    pub(super) fn is_open(&self, address: AddressId) -> bool {
        self.model.address(address).is_some_and(|found| {
            matches!(
                found.serving(),
                ServingState::Serving | ServingState::Paused
            )
        })
    }

    /// The address a contact can be dialed from now: reachable, open and with nothing of it
    /// in the way. A contact that is busy is woken again when that ends.
    fn idle_for_dial(&mut self, contact: ContactId) -> Option<AddressId> {
        let address = self.reachable(contact)?;
        if !self.is_open(address) {
            return None;
        }
        let talk = self.sessions.talk(contact, address);
        if talk.session.as_ref().is_some_and(|session| !session.ending) {
            return None;
        }
        if talk.session.is_some() || !matches!(talk.dial, Dial::Idle) {
            talk.again = true;
            return None;
        }
        Some(address)
    }

    /// Walks now, or puts the contact in line for a place.
    fn dial(&mut self, contact: ContactId, address: AddressId) {
        let keys = self.walk_order(contact);
        if self.sessions.held_back(contact, address, &keys) {
            return;
        }
        if self.sessions.has_place(address) {
            return self.walk(contact, address);
        }
        let joined = self.sessions.queue(contact);
        let talk = self.sessions.talks.get(&contact);
        // An act made before the contact could line up counts as it joins.
        if joined && talk.is_some_and(|talk| talk.asked) {
            self.sessions.put_first(contact);
        }
        self.make_room(contact, address);
    }

    /// A contact with a waiting text goes ahead of those only that are neither asked for nor
    /// hold a waiting text: behind the last one before it that is either.
    fn move_up(&mut self, contact: ContactId, address: AddressId) {
        let Some(line) = self.sessions.lines.get(&address) else {
            return;
        };
        let Some(at) = line.waiting.iter().position(|&other| other == contact) else {
            return;
        };
        let keeps = |index: &usize| {
            let other = line.waiting[*index];
            let talk = self.sessions.talks.get(&other);
            talk.is_some_and(|talk| talk.asked) || self.pending_texts(other).next().is_some()
        };
        let to = (0..at).rev().find(keeps).map_or(0, |last| last + 1);
        self.sessions.advance(address, at, to);
    }

    /// Every key is held and a text of `contact` waits: the dialed session idle longest, with
    /// nothing handed over, nothing to send and nothing to confirm, says goodbye. With none
    /// idle long enough yet the contact looks again later.
    pub(super) fn make_room(&mut self, contact: ContactId, address: AddressId) {
        if !self.sessions.lanes_full(address) || self.pending_texts(contact).next().is_none() {
            return;
        }
        self.move_up(contact, address);
        // One at a time: the lane being freed goes to the head of the line.
        if self.sessions.freeing(address) {
            return;
        }
        let talks = self.sessions.talks.iter();
        let idlest = talks
            .filter(|(_, talk)| talk.address == address && talk.confirms.is_empty())
            .filter_map(|(&other, talk)| {
                let session = talk.session.as_ref().filter(|session| session.is_idle())?;
                Some((session.used, other))
            })
            .filter(|&(_, other)| {
                // What a lost journal never saves is not confirmed later either.
                (self.journal_lost || !self.sessions.unconfirmed.waits(other))
                    && !self.has_receipts(other)
                    && self.pending_texts(other).next().is_none()
            })
            .min();
        let now = Instant::now();
        match idlest {
            Some((used, other)) if used + EVICT_AFTER <= now => {
                if let Some(session) = self.sessions.live(other) {
                    session.say_bye();
                }
            }
            found => {
                let at = found.map_or(now + EVICT_AFTER, |(used, _)| used + EVICT_AFTER);
                self.sessions.set_due(contact, Some(at));
            }
        }
    }

    /// Dials the waiting contacts of an address while it has places.
    pub(super) fn fill_places(&mut self, address: AddressId) {
        while !self.sessions.stopped && self.sessions.has_place(address) {
            let Some(contact) = self.sessions.next_waiting(address) else {
                break;
            };
            self.rouse(contact);
        }
        let line = self.sessions.lines.get(&address);
        let texts = line.and_then(|line| {
            let mut waiting = line.waiting.iter().copied();
            waiting.find(|&contact| self.pending_texts(contact).next().is_some())
        });
        if let Some(contact) = texts {
            self.make_room(contact, address);
        }
    }

    /// Dials the keys of a contact on a spawned call.
    fn walk(&mut self, contact: ContactId, address: AddressId) {
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return;
        };
        let order = self.walk_order(contact);
        if order.is_empty() {
            return;
        }
        let (stop, stopped) = oneshot::channel();
        let talk = self.sessions.talk(contact, address);
        talk.dial = Dial::Walking(Some(stop));
        talk.asked = false;
        let begun = talk.forgotten;
        self.sessions.unqueue(contact);
        self.sessions.walk_began(contact, address);
        self.sessions.set_due(contact, None);
        self.spawn_or(
            async move {
                let outcome = connect_contact(host.as_ref(), &order, stopped).await;
                drop(host);
                Some(outcome)
            },
            || None,
            move |owner: &mut Self, outcome| owner.walked(contact, address, begun, outcome),
        );
    }

    fn walked(
        &mut self,
        contact: ContactId,
        address: AddressId,
        begun: u32,
        outcome: Option<Result<Connected<StreamOf<E>>, WalkError>>,
    ) {
        self.trace(|| {
            let outcome = match &outcome {
                Some(Ok(_)) => "a stream".to_owned(),
                Some(Err(WalkError::AllFailed(failed))) => {
                    let errors: Vec<String> =
                        failed.iter().map(|dial| dial.error.to_string()).collect();
                    format!("every key failed: {errors:?}")
                }
                Some(Err(error)) => error.to_string(),
                None => "a panic".to_owned(),
            };
            format!("{contact:?}: dialed from {address:?}: {outcome}")
        });
        self.sessions.walk_over(address);
        let mut stale = false;
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.dial = Dial::Idle;
            stale = talk.forgotten != begun;
        }
        match outcome {
            // Its lane stays with the stream.
            Some(Ok(Connected {
                key,
                stream,
                path,
                failed,
            })) => {
                let found = self.model.contact(contact);
                let live = found.is_some_and(|found| found.keys().is_live(key));
                // A walk of before a key change probes nothing: the probe would count as fresh.
                if !stale && !live && self.offered_to_try(contact) == Some(key) {
                    // Only a greeting under the offered key says that the move stands.
                    self.probe(contact, address, key, Some(stream));
                } else {
                    let refused = self.refused_current(contact, key, &failed);
                    let wired = Wired {
                        stream,
                        peer: key,
                        dialed: true,
                        path,
                    };
                    if live {
                        self.offer(contact, address, wired);
                    } else {
                        // A key that is not the contact's brings no session of it.
                        self.discard(contact, address, wired);
                    }
                    // It may have moved, and the word of that was lost.
                    if let Some(old) = refused {
                        self.follow(contact, old);
                    }
                    self.recover(contact);
                }
            }
            Some(Err(WalkError::Cancelled { .. })) => self.sessions.free_lane(contact),
            Some(Err(error)) => {
                // A failed walk of before a key change may not pause the dial that follows it.
                if !stale {
                    self.failed(contact, walk_verdict(&error));
                    if matches!(error, WalkError::AllFailed(_)) {
                        self.recover(contact);
                    }
                }
                match error {
                    // The walk kept the lane of the key it halted at: nobody needs it.
                    WalkError::Halted {
                        at,
                        cause: Halt::Error(cause),
                        ..
                    } => {
                        // The far side took the stream and reset it before its answer was
                        // read: it opened and never greeted, so the offered key is tried.
                        let reset = matches!(cause, SdkError::Forward(ForwardError::StreamReset));
                        if reset && !stale {
                            self.ungreeted(contact, at);
                        }
                        self.release(contact, address, vec![at]);
                    }
                    _ => self.sessions.free_lane(contact),
                }
            }
            // The walk panicked. Which key's lane it held is not known: each is freed.
            None => {
                self.output.error(ErrorCode::Internal);
                self.failed(contact, Verdict::Retry);
                let keys = self.walk_order(contact);
                self.release(contact, address, keys);
            }
        }
        self.join_if_idle(address);
        self.settle_talk(contact);
        self.fill_places(address);
    }

    /// The current key of `contact`, when it refused this walk and another key answered.
    fn refused_current(
        &self,
        contact: ContactId,
        answered: PeerKey,
        failed: &[FailedDial],
    ) -> Option<PeerKey> {
        let current = self.model.contact(contact)?.keys().current();
        let refused = failed
            .iter()
            .any(|dial| dial.key == current && verdict(&dial.error) == Verdict::Refused);
        (answered != current && refused).then_some(current)
    }

    /// Frees the lanes of dialed keys on a spawned call.
    pub(super) fn release(&mut self, contact: ContactId, address: AddressId, keys: Vec<PeerKey>) {
        // A host that is down ends its dialed streams at its join.
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return self.sessions.free_lane(contact);
        };
        self.sessions.talk(contact, address).dial = Dial::Releasing;
        self.sessions.releasing(address, &keys);
        let freed = keys.clone();
        self.spawn_or(
            async move {
                for key in keys {
                    // It fails only on a host that is ending, which frees its lanes itself.
                    let _ = host.release(key).await;
                }
                drop(host);
                true
            },
            || false,
            move |owner: &mut Self, returned| {
                if !returned {
                    owner.output.error(ErrorCode::Internal);
                }
                if let Some(talk) = owner.sessions.talks.get_mut(&contact) {
                    talk.dial = Dial::Idle;
                }
                owner.sessions.free_lane(contact);
                for held in owner.sessions.released(address, &freed) {
                    owner.rouse(held);
                }
                owner.join_if_idle(address);
                owner.settle_talk(contact);
                owner.fill_places(address);
            },
        );
    }

    /// An attempt brought no session.
    pub(super) fn failed(&mut self, contact: ContactId, verdict: Verdict) {
        if self.reachable(contact).is_none() {
            return;
        }
        let now = Instant::now();
        let talk = self.sessions.talks.get_mut(&contact);
        let Some(talk) = talk.filter(|talk| talk.session.is_none()) else {
            return;
        };
        talk.failures = talk.failures.saturating_add(1);
        // A trigger while the attempt ran has been tried, but the user's act is not lost.
        let asked = std::mem::take(&mut talk.asked);
        talk.again = false;
        talk.wanted = asked;
        talk.not_before = Some(now + RETRY_FIRST);
        let delay = match verdict {
            _ if asked => Some(RETRY_FIRST),
            Verdict::Retry => Some(retry_delay(talk.failures - 1)),
            Verdict::Refused => Some(RETRY_MAX),
            Verdict::Never => None,
        };
        self.trace(|| format!("{contact:?}: no session ({verdict:?}), dialed again in {delay:?}"));
        self.sessions
            .set_due(contact, delay.map(|delay| now + delay));
    }

    /// A session the peer had greeted was lost: the contact is dialed once more, by a paused
    /// address only for a waiting text.
    pub(super) fn lost(&mut self, contact: ContactId) {
        let found = self.model.contact(contact);
        let address = found.and_then(|found| self.model.address(found.address()));
        let paused = address.is_some_and(|address| address.wanted() == RunState::Paused);
        self.ended(contact, RETRY_FIRST, !paused);
    }

    /// The peer said goodbye: only waiting texts dial again, unless a saved offer may be probed.
    pub(super) fn parted(&mut self, contact: ContactId) {
        self.ended(contact, RETRY_FIRST, false);
        self.probe_saved_offer(contact);
    }

    /// The peer broke the protocol, perhaps after its Hello: the delay grows with each such
    /// end in a row.
    pub(super) fn broke(&mut self, contact: ContactId) {
        let Some(talk) = self.sessions.talks.get_mut(&contact) else {
            return;
        };
        talk.breaks = talk.breaks.saturating_add(1);
        let delay = retry_delay(talk.breaks - 1);
        self.ended(contact, delay, false);
    }

    /// Sets when a contact is dialed again after its session; `wanted` without a text too.
    fn ended(&mut self, contact: ContactId, delay: Duration, wanted: bool) {
        if self.reachable(contact).is_none() {
            return;
        }
        self.trace(|| {
            format!("{contact:?}: session lost, without a text dialed again={wanted} in {delay:?}")
        });
        let now = Instant::now();
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.not_before = Some(now + RETRY_FIRST);
            talk.wanted = wanted;
        }
        self.sessions.set_due(contact, Some(now + delay));
    }
}

/// What a retry by itself can do after a failure; the order is from the most hopeful.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Verdict {
    Retry,
    /// The peer refuses our key, or is paused: rarely asked again.
    Refused,
    /// The dial could never work as it is asked for.
    Never,
}

pub(super) fn verdict(error: &SdkError) -> Verdict {
    match error {
        SdkError::AccessDenied => Verdict::Refused,
        SdkError::Network(
            NetworkError::InvalidAddress
            | NetworkError::InvalidConnectionSetting { .. }
            | NetworkError::InvalidLimits
            | NetworkError::AllowlistTooLarge,
        )
        | SdkError::Forward(ForwardError::InvalidTarget)
        | SdkError::Peer(PeerError::NotComposed)
        | SdkError::Config(_)
        | SdkError::Identity(_)
        | SdkError::AllowList(_)
        | SdkError::Setup(_) => Verdict::Never,
        _ => Verdict::Retry,
    }
}

/// A walk that tried every key is as hopeful as its most hopeful key.
fn walk_verdict(error: &WalkError) -> Verdict {
    match error {
        WalkError::AllFailed(failed) => {
            let verdicts = failed.iter().map(|dial| verdict(&dial.error));
            verdicts.min().unwrap_or(Verdict::Never)
        }
        WalkError::Halted {
            cause: Halt::Error(error),
            ..
        } => verdict(error),
        WalkError::Halted {
            cause: Halt::Expired,
            ..
        }
        | WalkError::Cancelled { .. } => Verdict::Retry,
    }
}
