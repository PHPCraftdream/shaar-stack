//! What a key change does to the sessions: the signal of an open offer on the changing
//! side, the signal heard on the asked side, and the end of what still goes by a key that a
//! contact has left.

use shaar::PeerKey;

use super::{Env, Owner};
use crate::core::contacts::ContactId;
use crate::core::proto::DriverCommand;

impl<E: Env> Owner<E> {
    /// The peer of the contact's session says it has an offer for us.
    pub(super) fn offer_heard(&mut self, contact: ContactId) {
        let talk = self.sessions.talks.get(&contact);
        let session = talk.and_then(|talk| talk.session.as_ref());
        if let Some(peer) = session.map(|session| session.peer) {
            self.follow(contact, peer);
        }
    }

    /// Tells the contact of an open offer, over a greeted session of the address that
    /// offers. A full channel leaves it to the next top-up.
    pub(super) fn signal_offer(&mut self, contact: ContactId) {
        let Some(address) = self.offering(contact) else {
            return;
        };
        let Some(session) = self.sessions.live(contact) else {
            return;
        };
        if session.greeted
            && session.address == address
            && session.commands.try_send(DriverCommand::KeyChange).is_err()
        {
            session.backlog = true;
        }
    }

    /// The same for every contact with a session, when offers have just been made.
    pub(in crate::runtime::owner) fn signal_offers(&mut self) {
        let talks = self.sessions.talks.iter();
        let live: Vec<ContactId> = talks
            .filter(|(_, talk)| talk.session.is_some())
            .map(|(&contact, _)| contact)
            .collect();
        for contact in live {
            self.signal_offer(contact);
        }
    }

    /// The current key of `contact` is `target` from now on: what still goes by another key
    /// ends, and with `dial` the contact is dialed at once. Its conversation and outbox stay.
    /// `true` when a session by `target` was running already.
    pub(in crate::runtime::owner) fn switch_talk(
        &mut self,
        contact: ContactId,
        target: PeerKey,
        dial: bool,
    ) -> bool {
        self.sessions.set_due(contact, None);
        self.sessions.unqueue(contact);
        let mut there = false;
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.cancel_walk();
            talk.forget_attempts();
            let address = talk.address;
            match &mut talk.session {
                Some(session) if session.peer != target => session.say_bye(),
                Some(session) => there = !session.ending,
                None => {}
            }
            if let Some(wired) = talk.offered.take_if(|wired| wired.peer != target) {
                self.discard(contact, address, wired);
            }
        }
        if dial {
            self.rouse(contact);
        }
        there
    }
}
