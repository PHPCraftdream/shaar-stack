//! What a key change does to the sessions: the signal of an open offer on the changing
//! side, the signal heard on the asked side, the proof a greeted session gives of a key,
//! the dial of an offered key, and the end of what still goes by a key that a contact has
//! left.

use shaar::{FrameReader, PeerKey};
use tokio::time::timeout;

use super::super::addresses::ending;
use super::dial::Verdict;
use super::limits::GREET_BOUND;
use super::state::Dial;
use super::{Env, OWN_NAME, Owner, StreamOf};
use crate::core::DisplayName;
use crate::core::contacts::{Contact, ContactId};
use crate::core::proto::{
    Conversation, ConversationEvent, Dialer, DriverCommand, Frame, MAX_FRAME_BYTES,
};
use crate::core::state::{AddressId, RunState};
use crate::runtime::net::{Host, Wire};

impl<E: Env> Owner<E> {
    /// The key of the contact's session, at its far end.
    fn session_peer(&self, contact: ContactId) -> Option<PeerKey> {
        let talk = self.sessions.talks.get(&contact)?;
        talk.session.as_ref().map(|session| session.peer)
    }

    /// The peer of the contact's session says it has an offer for us.
    pub(super) fn offer_heard(&mut self, contact: ContactId) {
        if let Some(peer) = self.session_peer(contact) {
            self.follow(contact, peer);
        }
    }

    /// The contact's session was greeted: its key has proven itself, and an offered one
    /// that greets is the contact's from now on.
    pub(super) fn session_greeted(&mut self, contact: ContactId) {
        self.trace(|| format!("{contact:?}: the session is greeted"));
        self.sessions.greeted(contact);
        if let Some(peer) = self.session_peer(contact) {
            self.take_offered(contact, peer);
            self.key_proven(contact, peer);
        }
        self.signal_offer(contact);
    }

    /// A dialed session by `peer` ended without a greeting. When that was the current key,
    /// the offered one is tried once nothing else runs for the contact.
    pub(super) fn ungreeted(&mut self, contact: ContactId, peer: PeerKey) {
        let found = self.model.contact(contact);
        if found.is_some_and(|found| found.keys().current() == peer)
            && let Some(talk) = self.sessions.talks.get_mut(&contact)
        {
            talk.untried = true;
        }
    }

    /// Dials the offered key of `contact`, if there is one to try.
    pub(super) fn probe_offered(&mut self, contact: ContactId) {
        let Some(address) = self.reachable(contact) else {
            return;
        };
        let own = self.model.address(address);
        let paused = own.is_none_or(|own| own.wanted() == RunState::Paused);
        if !self.is_open(address) || (paused && self.pending_texts(contact).next().is_none()) {
            return;
        }
        if let Some(target) = self.offered_to_try(contact) {
            self.probe(contact, address, target, None);
        }
    }

    /// A saved offer may have been accepted without us hearing it, and nobody says so again:
    /// with no session, the offered key is asked once the contact is idle.
    pub(in crate::runtime::owner) fn probe_saved_offer(&mut self, contact: ContactId) {
        if self
            .model
            .contact(contact)
            .and_then(Contact::offered)
            .is_none()
            || self.sessions.live(contact).is_some()
        {
            return;
        }
        let Some(talk) = self.sessions.talks.get(&contact) else {
            return self.probe_offered(contact);
        };
        let idle = talk.session.is_none() && matches!(talk.dial, Dial::Idle);
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.untried = true;
        }
        if idle {
            self.settle_talk(contact);
        }
    }

    /// Waits for the greeting of the offered key, on the stream a walk opened to it or on one
    /// dialed now. Nothing is sent and nothing is taken for the contact's: the greeting says
    /// that the other side has moved us there.
    pub(super) fn probe(
        &mut self,
        contact: ContactId,
        address: AddressId,
        target: PeerKey,
        opened: Option<StreamOf<E>>,
    ) {
        let host = self.lifecycle.hosts.get(&address).cloned();
        let identity = self.sessions.identities.get(&address);
        let name = DisplayName::new(OWN_NAME);
        let (Some(host), Some(identity), Ok(name)) = (host, identity, name) else {
            return self.sessions.free_lane(contact);
        };
        let conversation = Box::new(Conversation::new(identity, name, target));
        // As a release of the key: the contact is not walked and the key not dialed until
        // it is over.
        let talk = self.sessions.talk(contact, address);
        talk.dial = Dial::Releasing;
        let begun = talk.forgotten;
        self.sessions.releasing(address, &[target]);
        let walked = opened.is_some();
        let status = host.status();
        self.spawn_or(
            async move {
                let greeted = tokio::select! {
                    biased;
                    () = ending(status) => false,
                    greeted = async {
                        let stream = match opened {
                            Some(stream) => Some(stream),
                            None => host.open(target).await.ok(),
                        };
                        match stream {
                            Some(stream) => greets(conversation, stream).await,
                            None => false,
                        }
                    } => greeted,
                };
                // It fails only on a host that is ending, which frees its lanes itself.
                let _ = host.release(target).await;
                drop(host);
                greeted
            },
            || false,
            move |owner: &mut Self, greeted| {
                owner.probed(contact, address, target, (walked, begun), greeted);
            },
        );
    }

    fn probed(
        &mut self,
        contact: ContactId,
        address: AddressId,
        target: PeerKey,
        (walked, begun): (bool, u32),
        greeted: bool,
    ) {
        let mut stale = false;
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.dial = Dial::Idle;
            stale = talk.forgotten != begun;
        }
        self.trace(|| format!("{contact:?}: the offered key was probed, greeted={greeted}"));
        self.sessions.free_lane(contact);
        for held in self.sessions.released(address, &[target]) {
            self.rouse(held);
        }
        if greeted {
            // The move was confirmed while the probe ran: nothing else dials for it any more.
            let found = self.model.contact(contact);
            let moved = found.is_some_and(|found| found.keys().current() == target);
            self.take_offered(contact, target);
            if moved {
                self.dial_after_probe(contact, address);
            }
        } else if !stale {
            // A walk that brought no session is made again later, as any that failed.
            if walked {
                self.failed(contact, Verdict::Retry);
            }
            self.recover(contact);
        }
        self.join_if_idle(address);
        self.settle_talk(contact);
        self.fill_places(address);
    }

    /// The far end took the probe of the contact's current key for a session and ended the one it
    /// had for it. So without a session now the contact is dialed at once: neither end was
    /// refused, and each would wait out the pause that follows a lost session.
    fn dial_after_probe(&mut self, contact: ContactId, address: AddressId) {
        let own = self.model.address(address);
        let paused = own.is_none_or(|own| own.wanted() == RunState::Paused);
        if paused && self.pending_texts(contact).next().is_none() {
            return;
        }
        if let Some(talk) = self.sessions.talks.get_mut(&contact) {
            talk.not_before = None;
        }
        self.rouse(contact);
    }

    /// Tells the contact of an open offer, once a session and rotation, over a greeted
    /// session of the address that offers. A full channel leaves it to the next top-up.
    ///
    /// Once only: if the asked side gives up after its retries, a long session brings no new
    /// word until an address of ours opens or the session is made again.
    pub(super) fn signal_offer(&mut self, contact: ContactId) {
        let Some((address, rotation)) = self.offering(contact) else {
            return;
        };
        let told = self.sessions.signalled.get(&contact).copied();
        let Some(session) = self.sessions.live(contact) else {
            return;
        };
        let word = (session.epoch, rotation);
        if !session.greeted || session.address != address || told == Some(word) {
            return;
        }
        if session.commands.try_send(DriverCommand::KeyChange).is_ok() {
            self.sessions.signalled.insert(contact, word);
            self.trace(|| format!("{contact:?}: our offer is signalled"));
        } else {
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

    /// Every open offer is told again at the next occasion.
    pub(in crate::runtime::owner) fn forget_signals(&mut self) {
        self.sessions.signalled.clear();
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

/// Whether the far end of `stream` greets as the peer of `conversation` does, within
/// [`GREET_BOUND`]. Nothing is sent, and nothing after the greeting is read.
async fn greets<S: Wire>(mut conversation: Box<Conversation>, stream: S) -> bool {
    if conversation.connect().is_err() {
        return false;
    }
    let mut reader = FrameReader::with_max(stream, MAX_FRAME_BYTES);
    let mut bytes = Vec::new();
    let read = timeout(GREET_BOUND, reader.recv_into(&mut bytes)).await;
    if !matches!(read, Ok(Ok(true))) {
        return false;
    }
    let Ok(Some(frame)) = Frame::decode(&bytes) else {
        return false;
    };
    matches!(
        conversation.receive(frame),
        Ok(Some(ConversationEvent::PeerHello(_)))
    )
}
