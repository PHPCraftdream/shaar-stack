//! The contacts of the addresses and the keys their hosts admit. `rotation` keeps the key
//! changes in line with the model, `start` previews and starts one, `end` withdraws offers,
//! cuts contacts from the old address and lets them back.
//!
//! Whom a host admits is said by [`Admission`](crate::core::rotation::Admission): the accepted
//! contacts of its address and those a key change brings to it or keeps on it. What a host
//! must not admit any more goes at once, so a block or a removal is answered when it is
//! saved; an admission waits until the accept that is in force is saved. `follow` asks a
//! contact about the key it offers, `switch` changes its keys.

mod end;
mod follow;
mod places;
mod rotation;
mod start;
mod switch;

pub(super) use follow::Follows;
pub(super) use rotation::KeyChanges;

use std::collections::{BTreeSet, HashMap};

use shaar::{AccessError, AllowList, PeerKey, RotationOfferError, RotatorError};

use super::output::{Reply, Ticket};
use super::{Env, Owner};
use crate::bridge::{self, ErrorCode, ShareCodeText};
use crate::core::DisplayName;
use crate::core::contacts::{Contact, ContactId, ConversationId, TrustState};
use crate::core::state::{AddressId, Command, Model};
use crate::runtime::data::{Record, Revision, StoreError};
use crate::runtime::net::Host;

/// What the owner keeps about contacts beside the model.
pub(super) struct ContactsState {
    /// Most keys one host admits.
    pub(super) key_capacity: usize,
    /// The id of the next new contact, above every id used in this run.
    pub(super) next_contact: u64,
    /// Likewise for its conversation.
    pub(super) next_conversation: u64,
    /// The revision of each accept in force that is not yet saved. A block or a removal
    /// takes it away, so what waits for it admits nothing.
    pub(super) unsaved: HashMap<ContactId, Revision>,
}

impl ContactsState {
    pub(super) fn new(key_capacity: usize) -> Self {
        Self {
            key_capacity,
            next_contact: 1,
            next_conversation: 1,
            unsaved: HashMap::new(),
        }
    }

    /// Whether an accept of the contact is in force and not yet saved.
    pub(super) fn awaits_save(&self, contact: ContactId) -> bool {
        self.unsaved.contains_key(&contact)
    }

    /// Takes what a loaded model fixes, such as the ids already used.
    pub(super) fn load(&mut self, model: &Model) {
        for address in model.addresses() {
            for contact in model.contacts_of(address.id()) {
                let contact_id = contact.id().get().saturating_add(1);
                let conversation = contact.conversation().get().saturating_add(1);
                self.next_contact = self.next_contact.max(contact_id);
                self.next_conversation = self.next_conversation.max(conversation);
            }
        }
    }
}

impl<E: Env> Owner<E> {
    pub(super) fn add_contact(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        code: ShareCodeText,
        name: DisplayName,
    ) {
        let added = self.added(address, &code, name);
        self.answer_contacts(ticket, added);
    }

    pub(super) fn rename_contact(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
        name: DisplayName,
    ) {
        let renamed = self.renamed(address, contact, name);
        self.answer_contacts(ticket, renamed);
    }

    /// Also unblocks.
    pub(super) fn accept_contact(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) {
        let accepted = self.accepted(address, contact);
        self.answer_contacts(ticket, accepted);
    }

    pub(super) fn block_contact(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) {
        let blocked = self.blocked(address, contact);
        self.answer_cut(ticket, blocked);
    }

    pub(super) fn remove_contact(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) {
        let removed = self.removed(address, contact);
        self.answer_cut(ticket, removed);
    }

    fn answer_contacts(&mut self, ticket: Ticket, done: Result<AddressId, ErrorCode>) {
        match done {
            Ok(address) => self.output.reply(ticket, Reply::Contacts(address)),
            Err(code) => self.output.fail(ticket, code),
        }
    }

    /// Answers a block or a removal once it is saved. The host has cut the keys already, so
    /// the page is shown the change also when it is not saved, with an error beside it: at
    /// once while the journal is far behind.
    fn answer_cut(&mut self, ticket: Ticket, done: Result<AddressId, ErrorCode>) {
        let address = match done {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        if self.behind() {
            self.output.reply(ticket, Reply::Contacts(address));
            return self.output.error((&StoreError::Failed).into());
        }
        let revision = self.revision;
        let ticket = self.output.park(ticket);
        self.after_durable(revision, move |owner: &mut Self, saved| {
            owner.output.reply(ticket, Reply::Contacts(address));
            if !saved {
                owner.output.error((&StoreError::Failed).into());
            }
        });
    }

    fn savable(&self) -> Result<(), ErrorCode> {
        if self.can_save() {
            Ok(())
        } else {
            Err((&StoreError::Failed).into())
        }
    }

    /// The address a page command means: the one it names, or, when the contact has since
    /// moved away from that one, the one the contact is on now.
    pub(super) fn meant(
        &self,
        address: bridge::AddressId,
        contact: &bridge::ContactId,
    ) -> bridge::AddressId {
        let now = || {
            let named = AddressId::try_from(&address).ok()?;
            let source = self.model.address(named)?.key();
            let found = self.model.contact(ContactId::try_from(contact).ok()?)?;
            let mut keys = found.keys().keys().iter();
            let moved =
                found.address() != named && keys.any(|&key| self.changes.moved_from(source, key));
            moved.then(|| bridge::AddressId::from(found.address()))
        };
        now().unwrap_or(address)
    }

    /// The contact a command names, when it is on that address.
    fn contact_on(
        &self,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) -> Result<(AddressId, ContactId), ErrorCode> {
        let address = AddressId::try_from(address)?;
        if self.model.address(address).is_none() {
            return Err(ErrorCode::UnknownAddress);
        }
        let contact = ContactId::try_from(contact)?;
        match self.model.contact(contact) {
            Some(found) if found.address() == address => Ok((address, contact)),
            _ => Err(ErrorCode::UnknownContact),
        }
    }

    /// Typing a contact's code is the user's consent: it is accepted with the add. It stays
    /// pending when the host has no room for one more key.
    fn added(
        &mut self,
        address: &bridge::AddressId,
        code: &ShareCodeText,
        name: DisplayName,
    ) -> Result<AddressId, ErrorCode> {
        self.savable()?;
        let address = AddressId::try_from(address)?;
        let key =
            PeerKey::from_share_code(code.as_str()).map_err(|error| ErrorCode::from(&error))?;
        // A contact that moved away from here would be taken along again, and the journal
        // gives it no data here: the user adds it where it is now.
        let source = self.model.address(address).map(|found| found.key());
        if source.is_some_and(|source| self.changes.moved_from(source, key)) {
            return Err(ErrorCode::ContactMovedAway);
        }
        let command = Command::AddContact {
            id: ContactId::new(self.contacts.next_contact),
            address,
            conversation: ConversationId::new(self.contacts.next_conversation),
            name,
            key,
        };
        // The model refuses an own key and a key another contact of the address holds.
        self.model
            .apply(command)
            .map_err(|error| ErrorCode::from(&error))?;
        let contact = ContactId::new(self.contacts.next_contact);
        self.contacts.next_contact = self.contacts.next_contact.saturating_add(1);
        self.contacts.next_conversation = self.contacts.next_conversation.saturating_add(1);
        if self.admitted(address).len() < self.contacts.key_capacity {
            let trust = TrustState::Accepted;
            self.model
                .apply(Command::SetTrust { contact, trust })
                .map_err(|error| ErrorCode::from(&error))?;
            self.admit_once_saved(contact);
        } else {
            self.commit();
        }
        Ok(address)
    }

    fn renamed(
        &mut self,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
        name: DisplayName,
    ) -> Result<AddressId, ErrorCode> {
        let (address, contact) = self.contact_on(address, contact)?;
        let changes = self
            .model
            .apply(Command::RenameContact { contact, name })
            .map_err(|error| ErrorCode::from(&error))?;
        if !changes.is_empty() {
            self.commit();
        }
        Ok(address)
    }

    fn accepted(
        &mut self,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) -> Result<AddressId, ErrorCode> {
        self.savable()?;
        let (address, contact) = self.contact_on(address, contact)?;
        // Capacity first: a host admits a bounded number of keys.
        let more = self
            .model
            .contact(contact)
            .filter(|found| found.trust() != TrustState::Accepted)
            .map_or(0, |found| found.keys().key_count());
        if more > 0 && self.admitted(address).len() + more > self.contacts.key_capacity {
            return Err(ErrorCode::LimitExceeded);
        }
        let trust = TrustState::Accepted;
        let changes = self
            .model
            .apply(Command::SetTrust { contact, trust })
            .map_err(|error| ErrorCode::from(&error))?;
        if changes.is_empty() {
            // Nothing to wait for: an accept that still waits admits by itself.
            self.admit_contact(contact);
        } else {
            self.admit_once_saved(contact);
        }
        Ok(address)
    }

    /// Saves the accept of `contact` and admits it once it is saved.
    fn admit_once_saved(&mut self, contact: ContactId) {
        let revision = self.commit();
        self.contacts.unsaved.insert(contact, revision);
        self.after_durable(revision, move |owner: &mut Self, saved| {
            // A block, a removal or a later accept may have taken its place.
            if saved && owner.contacts.unsaved.get(&contact) == Some(&revision) {
                owner.contacts.unsaved.remove(&contact);
                owner.admit_contact(contact);
            }
        });
        // A move that waited for the contact to be accepted is made now.
        self.rotations_changed();
    }

    /// Admits a contact whose accept is saved, and has it dialed. It is taken where it is
    /// now: a key change may have moved it since the accept.
    pub(super) fn admit_contact(&mut self, contact: ContactId) {
        let Some(address) = self.model.contact(contact).map(Contact::address) else {
            return;
        };
        let saved = self.saved_keys(address);
        let mut keys = self.keys_of(contact);
        keys.retain(|key| saved.contains(key));
        if !keys.is_empty() {
            self.let_in(address, &keys);
            self.wake_talk(contact);
        }
        // A follow of it may have waited for this.
        self.follow_resume(contact);
        // A key change may name it on other addresses too.
        self.sync_hosts();
    }

    /// Every key a host of `address` admits now.
    pub(super) fn admitted(&self, address: AddressId) -> BTreeSet<PeerKey> {
        let admission = self.changes.admission(&self.model);
        admission.admitted(address, |_| true)
    }

    /// Of those, the keys a running host may be given: of contacts whose accept is saved.
    fn saved_keys(&self, address: AddressId) -> BTreeSet<PeerKey> {
        let admission = self.changes.admission(&self.model);
        admission.admitted(address, |contact| !self.contacts.awaits_save(contact))
    }

    /// Brings a new host in line with what changed while it started.
    pub(super) fn reconcile_admitted(&mut self, address: AddressId, started_with: &AllowList) {
        let keys = started_with.keys().iter().copied().collect();
        self.lifecycle.given.insert(address, keys);
        self.drop_recorded_cuts(address);
        self.sync(vec![address]);
        self.admit_left_out(address);
    }

    /// The journal's attach left the keys it then recorded as cut out of the start, and it
    /// may have lifted or dropped such a record since. What the host is taken to hold is
    /// allowed again, which changes nothing for a key that it has.
    fn admit_left_out(&mut self, address: AddressId) {
        if !self.changes.open() {
            return;
        }
        let given = self.lifecycle.given.get(&address).into_iter().flatten();
        let held: Vec<PeerKey> = given.copied().collect();
        if !held.is_empty() {
            self.after_durable(self.revision, move |owner: &mut Self, saved| {
                if saved {
                    owner.admit_added(address, held);
                }
            });
        }
    }

    /// Brings every up host in line, when there are key changes to follow.
    pub(super) fn sync_hosts(&mut self) {
        if self.changes.open() {
            let up = self.lifecycle.hosts.keys().copied().collect();
            self.sync(up);
        }
    }

    /// What a host of `addresses` holds and should not goes at once; the rest it should hold
    /// is admitted once that is saved.
    fn sync(&mut self, addresses: Vec<AddressId>) {
        let wanted: Vec<_> = {
            let admission = self.changes.admission(&self.model);
            addresses
                .into_iter()
                .map(|address| {
                    let all = admission.admitted(address, |_| true);
                    let saved =
                        admission.admitted(address, |contact| !self.contacts.awaits_save(contact));
                    (address, all, saved)
                })
                .collect()
        };
        for (address, all, saved) in wanted {
            let Some(given) = self.lifecycle.given.get(&address) else {
                continue;
            };
            // A key whose accept is not saved goes too: that accept admits it once it is.
            let gone: Vec<PeerKey> = given
                .iter()
                .filter(|key| !saved.contains(key))
                .copied()
                .collect();
            self.shut_out(address, &gone);
            let given = self.lifecycle.given.get(&address);
            let added: Vec<PeerKey> = all
                .into_iter()
                .filter(|key| given.is_none_or(|given| !given.contains(key)))
                .collect();
            if !added.is_empty() {
                self.after_durable(self.revision, move |owner: &mut Self, saved| {
                    if saved {
                        owner.admit_added(address, added);
                    }
                });
            }
        }
    }

    fn admit_added(&mut self, address: AddressId, mut added: Vec<PeerKey>) {
        let saved = self.saved_keys(address);
        added.retain(|key| saved.contains(key));
        self.let_in(address, &added);
    }

    /// The conversation and its outbox stay.
    fn blocked(
        &mut self,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) -> Result<AddressId, ErrorCode> {
        let (address, contact) = self.contact_on(address, contact)?;
        self.cancel_redirect(contact);
        let marked = self.cut_moved(contact);
        let trust = TrustState::Blocked;
        let changes = self
            .model
            .apply(Command::SetTrust { contact, trust })
            .map_err(|error| ErrorCode::from(&error))?;
        // Fail closed: the host first, also when the block cannot be saved.
        self.contacts.unsaved.remove(&contact);
        let keys = self.keys_of(contact);
        self.shut_everywhere(address, &keys);
        self.hush_talk(contact);
        if !changes.is_empty() || marked {
            self.commit();
        }
        self.rotations_changed();
        Ok(address)
    }

    fn removed(
        &mut self,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) -> Result<AddressId, ErrorCode> {
        let (address, contact) = self.contact_on(address, contact)?;
        self.cancel_redirect(contact);
        let Some(found) = self.model.contact(contact) else {
            return Err(ErrorCode::UnknownContact);
        };
        let conversation = found.conversation();
        let keys = self.keys_of(contact);
        // Its marks are saved with the removal below.
        self.cut_moved(contact);
        self.model
            .apply(Command::RemoveContact { contact })
            .map_err(|error| ErrorCode::from(&error))?;
        self.contacts.unsaved.remove(&contact);
        self.follows.forget(contact);
        self.shut_everywhere(address, &keys);
        self.forget_talk(contact);
        self.output.forget_chat((address, contact));
        // The contact and its history go as one revision.
        let mut records = vec![Record::Model(self.model.snapshot())];
        records.extend(self.history.remove(conversation));
        self.append(records);
        self.rotations_changed();
        Ok(address)
    }

    /// A block and a removal always work: a running redirect of the contact ends first.
    fn cancel_redirect(&mut self, contact: ContactId) {
        // Refused only when no redirect runs.
        let _ = self.model.apply(Command::CancelRedirect { contact });
    }

    fn keys_of(&self, contact: ContactId) -> Vec<PeerKey> {
        self.model
            .contact(contact)
            .map_or_else(Vec::new, |found| found.keys().keys().to_vec())
    }

    /// Admits `keys` on the host of `address`, when one is up.
    fn let_in(&mut self, address: AddressId, keys: &[PeerKey]) {
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        let given = self.lifecycle.given.entry(address).or_default();
        let mut allowed = Vec::with_capacity(keys.len());
        for &key in keys {
            match host.allow(key) {
                Ok(()) => {
                    given.insert(key);
                    allowed.push(key);
                }
                // A closed host admits nobody: its successor starts from the model.
                Err(AccessError::Closed) => {}
                Err(error) => self.output.error((&error).into()),
            }
        }
        self.reapply(address, allowed);
    }

    /// An offer or a move of a key that left the list of the host of `address` is not on it
    /// any more: the journal puts back what it records, in one call for all of `keys`.
    fn reapply(&mut self, address: AddressId, keys: Vec<PeerKey>) {
        let source = self.model.address(address).map(|found| found.key());
        let (Some(journal), Some(source)) = (&self.changes.journal, source) else {
            return;
        };
        if keys.is_empty() || self.changes.stopped {
            return;
        }
        let journal = journal.clone();
        self.spawn_or(
            async move { journal.reapply(source, &keys).await },
            || Err(RotatorError::Busy),
            |owner: &mut Self, done| match done {
                // Removed again meanwhile, or the shutdown.
                Ok(())
                | Err(
                    RotatorError::Closed | RotatorError::Offer(RotationOfferError::NotActive),
                ) => {}
                Err(error) => owner.output.error((&error).into()),
            },
        );
    }

    /// [`Self::shut_out`] on `address`, and on every other host that does not admit a key:
    /// a key change that still runs must not bring a cut contact onto a new address.
    fn shut_everywhere(&mut self, address: AddressId, keys: &[PeerKey]) {
        self.shut_out(address, keys);
        let elsewhere: Vec<(AddressId, Vec<PeerKey>)> = {
            let admission = self.changes.admission(&self.model);
            let others = self.lifecycle.hosts.keys().copied();
            others
                .filter(|&other| other != address)
                .map(|other| {
                    let admitted = admission.admitted(other, |_| true);
                    let gone = keys.iter().copied();
                    (other, gone.filter(|key| !admitted.contains(key)).collect())
                })
                .collect()
        };
        for (other, gone) in elsewhere {
            self.shut_out(other, &gone);
        }
    }

    /// Refuses `keys` on the host of `address` and closes the streams they dialed to it.
    fn shut_out(&mut self, address: AddressId, keys: &[PeerKey]) {
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        for &key in keys {
            if let Some(given) = self.lifecycle.given.get_mut(&address) {
                given.remove(&key);
            }
            match host.remove(key) {
                Ok(()) | Err(AccessError::Closed | AccessError::UnknownKey) => {}
                Err(error) => self.output.error((&error).into()),
            }
        }
    }
}

/// The owner without its loop, for the cases that need a host before the lifecycle leaf
/// starts any.
#[cfg(test)]
pub(in crate::runtime) mod probe {
    use std::sync::Arc;

    use shaar::identity::Identity;
    use shaar::{AllowList, PeerKey};
    use tokio::sync::{mpsc, watch};

    use super::super::{Owner, QrKeys};
    use crate::core::state::AddressId;
    use crate::runtime::data::{Journal, KeyStore, MemoryClock, MemoryPicker, Revision};
    use crate::runtime::net::{Inbound, Net, RotationId, Rotations};

    type Seams<N, K, J> = (N, K, J, MemoryPicker, MemoryClock);

    pub(in crate::runtime) struct Bench<N: Net, K: KeyStore, J: Journal> {
        owner: Owner<Seams<N, K, J>>,
        durable: watch::Receiver<Revision>,
    }

    impl<N: Net, K: KeyStore, J: Journal> Bench<N, K, J> {
        /// An owner with what `journal` holds.
        pub(in crate::runtime) async fn load(net: N, keys: K, journal: J) -> Self {
            let (inbound, _) = mpsc::channel(1);
            let (notes, _) = mpsc::channel(1);
            let durable = journal.durable();
            let saved = journal.load().await;
            let seams = (
                net,
                keys,
                journal,
                MemoryPicker::default(),
                MemoryClock::default(),
            );
            let mut owner = Owner::new(seams, inbound, notes, watch::Sender::new(QrKeys::new()));
            owner.load(saved);
            Self { owner, durable }
        }

        /// Releases what is durable and takes every event that is owed.
        pub(in crate::runtime) fn settle(&mut self) -> Vec<String> {
            let saved = *self.durable.borrow_and_update();
            if !self.owner.journal_lost && self.durable.has_changed().is_err() {
                self.owner.lose_journal();
            }
            self.owner.release_gate(saved);
            let owner = &mut self.owner;
            std::iter::from_fn(|| owner.output.render(&owner.model, &owner.history)).collect()
        }

        pub(in crate::runtime) fn send(&mut self, command: &str) -> Vec<String> {
            self.owner.command(command);
            self.settle()
        }

        /// The keys a host of `address` would be started with now, its own contacts' only,
        /// in the order of the list.
        pub(in crate::runtime) fn admitted_keys(&self, address: AddressId) -> Vec<PeerKey> {
            let admitted = self.owner.admitted(address);
            let contacts = self.owner.model.contacts_of(address);
            contacts
                .flat_map(|contact| contact.keys().keys().iter().copied())
                .filter(|key| admitted.contains(key))
                .collect()
        }

        /// Gives the owner an open journal whose view it has not read yet.
        pub(in crate::runtime) fn rotations(&mut self, rotations: Rotations) {
            self.owner.changes.journal = Some(rotations);
        }

        /// Advances one rotation; its call runs, its result waits for [`Bench::finish`].
        pub(in crate::runtime) fn advance(&mut self, id: RotationId) {
            self.owner.read_rotations();
            self.owner.advance_rotation(id);
        }

        /// Whether an advance of the rotation runs, or waits to be applied.
        pub(in crate::runtime) fn advancing(&self, id: RotationId) -> bool {
            self.owner.changes.advancing(id)
        }

        /// Applies the result of every call, and of the calls that those start.
        pub(in crate::runtime) async fn finish(&mut self) {
            while let Some(done) = self.owner.calls.join_next().await {
                self.owner.finish(done);
                self.settle();
            }
        }

        /// The identity of an address whose host the case puts in place.
        pub(in crate::runtime) fn identity(&mut self, address: AddressId, identity: Identity) {
            self.owner.sessions.keep_identity(address, identity);
        }

        /// A stream that a host admitted.
        pub(in crate::runtime) fn admit(&mut self, inbound: Inbound<N::Stream>) -> Vec<String> {
            self.owner.admit(inbound);
            self.settle()
        }

        /// Puts a host in place as if it had been up all along.
        pub(in crate::runtime) fn host(&mut self, address: AddressId, host: N::Host) {
            self.owner.lifecycle.hosts.insert(address, Arc::new(host));
        }

        /// A host that was started with `started_with` comes up now.
        pub(in crate::runtime) fn arrive(
            &mut self,
            address: AddressId,
            host: N::Host,
            started_with: &[PeerKey],
        ) -> Vec<String> {
            self.host(address, host);
            let started_with =
                AllowList::new(started_with.iter().copied()).expect("the keys are distinct");
            self.owner.reconcile_admitted(address, &started_with);
            self.settle()
        }
    }
}
