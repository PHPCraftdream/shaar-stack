//! When a contact is dialed.
//!
//! A trigger dials at once: an accept, an opened conversation, a new text, an address that
//! came up or resumed. After an attempt that failed or a session that was lost, nothing
//! dials the contact sooner than `RETRY_FIRST`; a trigger inside that time dials when it
//! is over. By itself a failed attempt is retried while texts wait, after a delay that
//! doubles with each failure up to `RETRY_MAX`, until the peer has said Hello. A lost
//! session is dialed once more, whether or not texts wait. What a retry cannot help is not
//! retried: a peer that refuses our key dials us itself once it accepts or resumes.
//!
//! So both ends may be idle although a session was wanted, as when a peer's new stream was
//! dropped for a dead one that then timed out. The side that held the dead one dials once
//! when it notices; waiting texts are retried; opening the conversation or sending dials;
//! and so does an address that comes up.
//!
//! An address the user has paused dials nobody by itself: only the user's own acts, and
//! the retries of waiting texts.
//!
//! An address runs at most `MAX_WALKS` walks and holds at most `MAX_LANES` dialed keys.
//! Contacts beyond that wait in line, first come first served.

use shaar::network::{ForwardError, NetworkError};
use shaar::startup::facade::PeerError;
use shaar::{PeerKey, SdkError, ServingState};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::limits::{RETRY_FIRST, retry_delay};
use super::state::{Dial, Wired};
use super::{Env, Owner, StreamOf};
use crate::bridge::ErrorCode;
use crate::core::contacts::{Contact, ContactId, TrustState};
use crate::core::proto::{Connected, Dialer, Halt, WalkError, connect_contact};
use crate::core::state::{AddressId, RunState};

impl<E: Env> Owner<E> {
    /// A trigger: accepted, opened, a new text, an address up or resumed, a free place. A
    /// live session needs nothing from it.
    pub(in crate::runtime::owner) fn wake_talk(&mut self, contact: ContactId) {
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

    /// The user paused the address: what would dial by itself is called off. Waiting texts
    /// keep their retries and their places in line.
    pub(in crate::runtime::owner) fn calm_address(&mut self, address: AddressId) {
        let talks = self.sessions.talks.iter();
        let here: Vec<ContactId> = talks
            .filter(|(_, talk)| talk.address == address)
            .map(|(&contact, _)| contact)
            .collect();
        for contact in here {
            if self.pending_texts(contact).next().is_none() {
                self.sessions.unqueue(contact);
            }
            if let Some(talk) = self.sessions.talks.get_mut(&contact) {
                talk.wanted = false;
                talk.again = false;
            }
        }
    }

    /// An address may be open now: its accepted contacts may have to be dialed.
    pub(in crate::runtime::owner) fn wake_address(&mut self, address: AddressId) {
        let accepted: Vec<ContactId> = self
            .model
            .contacts_of(address)
            .filter(|found| found.trust() == TrustState::Accepted)
            .map(Contact::id)
            .collect();
        for contact in accepted {
            self.wake_talk(contact);
        }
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

    /// The address of a contact that may have a session now: accepted and saved so, on a
    /// host that is not stopping.
    pub(super) fn reachable(&self, contact: ContactId) -> Option<AddressId> {
        if self.sessions.stopped {
            return None;
        }
        let found = self.model.contact(contact)?;
        let address = found.address();
        (found.trust() == TrustState::Accepted
            && !self.contacts.awaits_save(contact)
            && self.lifecycle.hosts.contains_key(&address))
        .then_some(address)
    }

    /// Whether an address is open for dialing. A start in flight shows as `Starting` until
    /// its host opens or stays paused; any pause after that leaves the address open.
    fn is_open(&self, address: AddressId) -> bool {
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
        if self.sessions.has_place(address) {
            self.walk(contact, address);
        } else {
            self.sessions.queue(contact);
        }
    }

    /// Dials the waiting contacts of an address while it has places.
    pub(super) fn fill_places(&mut self, address: AddressId) {
        while !self.sessions.stopped && self.sessions.has_place(address) {
            let Some(contact) = self.sessions.next_waiting(address) else {
                break;
            };
            self.wake_talk(contact);
        }
    }

    /// Dials the keys of a contact on a spawned call.
    fn walk(&mut self, contact: ContactId, address: AddressId) {
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return;
        };
        let Some(found) = self.model.contact(contact) else {
            return;
        };
        let order = found.keys().dial_order();
        let (stop, stopped) = oneshot::channel();
        self.sessions.talk(contact, address).dial = Dial::Walking(Some(stop));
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
            move |owner: &mut Self, outcome| owner.walked(contact, address, outcome),
        );
    }

    fn walked(
        &mut self,
        contact: ContactId,
        address: AddressId,
        outcome: Option<Result<Connected<StreamOf<E>>, WalkError>>,
    ) {
        self.sessions.walk_over(address);
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.dial = Dial::Idle;
        }
        match outcome {
            // Its lane stays with the stream.
            Some(Ok(Connected { key, stream, .. })) => {
                let wired = Wired {
                    stream,
                    peer: key,
                    dialed: true,
                };
                self.offer(contact, address, wired);
            }
            Some(Err(WalkError::Cancelled { .. })) => self.sessions.free_lane(contact),
            Some(Err(error)) => {
                self.failed(contact, walk_hopeless(&error));
                match error {
                    // The walk kept the lane of the key it halted at: nobody needs it.
                    WalkError::Halted {
                        at,
                        cause: Halt::Error(_),
                        ..
                    } => self.release(contact, address, vec![at]),
                    _ => self.sessions.free_lane(contact),
                }
            }
            // The walk panicked. Which key's lane it held is not known: each is freed.
            None => {
                self.output.error(ErrorCode::Internal);
                self.failed(contact, false);
                let found = self.model.contact(contact);
                let keys = found.map_or_else(Vec::new, |found| found.keys().keys().to_vec());
                self.release(contact, address, keys);
            }
        }
        self.join_if_idle(address);
        self.settle_talk(contact);
        self.fill_places(address);
    }

    /// Frees the lanes of dialed keys on a spawned call.
    pub(super) fn release(&mut self, contact: ContactId, address: AddressId, keys: Vec<PeerKey>) {
        // A host that is down ends its dialed streams at its join.
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return self.sessions.free_lane(contact);
        };
        self.sessions.talk(contact, address).dial = Dial::Releasing;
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
                owner.join_if_idle(address);
                owner.settle_talk(contact);
                owner.fill_places(address);
            },
        );
    }

    /// An attempt brought no session; `hopeless` when a retry by itself cannot help.
    pub(super) fn failed(&mut self, contact: ContactId, hopeless: bool) {
        if self.reachable(contact).is_none() {
            return;
        }
        let now = Instant::now();
        let talk = self.sessions.talks.get_mut(&contact);
        let Some(talk) = talk.filter(|talk| talk.session.is_none()) else {
            return;
        };
        talk.failures = talk.failures.saturating_add(1);
        // What was asked for while the attempt ran has been tried.
        talk.again = false;
        talk.wanted = false;
        talk.not_before = Some(now + RETRY_FIRST);
        let due = (!hopeless).then(|| now + retry_delay(talk.failures - 1));
        self.sessions.set_due(contact, due);
    }

    /// A session the peer had greeted ended, not by us: the contact is dialed once more,
    /// by a paused address only for a waiting text.
    pub(super) fn lost(&mut self, contact: ContactId) {
        if self.reachable(contact).is_none() {
            return;
        }
        let due = Instant::now() + RETRY_FIRST;
        let found = self.model.contact(contact);
        let address = found.and_then(|found| self.model.address(found.address()));
        let paused = address.is_some_and(|address| address.wanted() == RunState::Paused);
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.not_before = Some(due);
            talk.wanted = !paused;
        }
        self.sessions.set_due(contact, Some(due));
    }
}

/// Whether a retry by itself cannot help after `error`: the peer refuses our key until it
/// changes its mind, or the dial could never work as it is asked for.
pub(super) fn hopeless(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Network(
            NetworkError::AccessDenied
                | NetworkError::InvalidAddress
                | NetworkError::InvalidLimits
                | NetworkError::AllowlistTooLarge
        ) | SdkError::Forward(ForwardError::AccessDenied | ForwardError::InvalidTarget)
            | SdkError::Peer(PeerError::NotComposed)
            | SdkError::Config(_)
            | SdkError::Identity(_)
            | SdkError::AllowList(_)
            | SdkError::Setup(_)
    )
}

/// A walk that tried every key is hopeless only when each key is.
fn walk_hopeless(error: &WalkError) -> bool {
    match error {
        WalkError::AllFailed(failed) => {
            !failed.is_empty() && failed.iter().all(|dial| hopeless(&dial.error))
        }
        WalkError::Halted {
            cause: Halt::Error(error),
            ..
        } => hopeless(error),
        WalkError::Halted {
            cause: Halt::Expired,
            ..
        }
        | WalkError::Cancelled { .. } => false,
    }
}
