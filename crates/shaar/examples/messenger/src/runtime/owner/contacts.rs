//! The contacts of the addresses, the keys their hosts admit, and the rotation preview.
//!
//! A host admits the keys of the accepted contacts of its address. A block or a removal cuts
//! them at once and is answered when it is saved; an admission waits until the accept that
//! is in force is saved.

use std::collections::{HashMap, HashSet};

use shaar::{AccessError, PeerKey, RotationBounds, RotationRequest, RotationTarget, plan_rotation};

use super::output::{Reply, Ticket};
use super::{Env, Owner};
use crate::bridge::{
    self, ErrorCode, EventBody, Grouping, RotationGroupView, RotationPreviewView,
    RotationTargetCode, RotationWarning, ShareCodeText,
};
use crate::core::DisplayName;
use crate::core::contacts::{ContactId, ConversationId, TrustState};
use crate::core::state::{AddressId, Command, Model};
use crate::runtime::data::{Record, Revision, StoreError};
use crate::runtime::errors::preview;
use crate::runtime::net::Host;

/// What the owner keeps about contacts beside the model.
pub(super) struct ContactsState {
    /// Most keys one host admits.
    key_capacity: usize,
    /// The id of the next new contact, above every id used in this run.
    next_contact: u64,
    /// Likewise for its conversation.
    next_conversation: u64,
    /// The revision of each accept in force that is not yet saved. A block or a removal
    /// takes it away, so what waits for it admits nothing.
    unsaved: HashMap<ContactId, Revision>,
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

/// Every key a host of `address` admits.
pub(super) fn admitted_keys(model: &Model, address: AddressId) -> impl Iterator<Item = PeerKey> {
    model
        .contacts_of(address)
        .filter(|contact| contact.trust() == TrustState::Accepted)
        .flat_map(|contact| contact.keys().keys().iter().copied())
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

    /// Plans with the SDK's planner and changes nothing.
    pub(super) fn preview_rotation(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        chosen: Vec<bridge::ContactId>,
        grouping: Grouping,
    ) {
        match self.previewed(address, &chosen, grouping) {
            Ok(view) => {
                let body = EventBody::RotationPreview(view);
                self.output.reply(ticket, Reply::Body(body));
            }
            Err(code) => self.output.fail(ticket, code),
        }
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

    /// A new contact is pending: nothing is admitted or dialed.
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
        self.contacts.next_contact = self.contacts.next_contact.saturating_add(1);
        self.contacts.next_conversation = self.contacts.next_conversation.saturating_add(1);
        self.commit();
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
        if more > 0
            && admitted_keys(&self.model, address).count() + more > self.contacts.key_capacity
        {
            return Err(ErrorCode::LimitExceeded);
        }
        let trust = TrustState::Accepted;
        let changes = self
            .model
            .apply(Command::SetTrust { contact, trust })
            .map_err(|error| ErrorCode::from(&error))?;
        if changes.is_empty() {
            // Nothing to wait for: an accept that still waits admits by itself.
            self.admit_contact(address, contact);
        } else {
            let revision = self.commit();
            self.contacts.unsaved.insert(contact, revision);
            self.after_durable(revision, move |owner: &mut Self, saved| {
                // A block, a removal or a later accept may have taken its place.
                if saved && owner.contacts.unsaved.get(&contact) == Some(&revision) {
                    owner.contacts.unsaved.remove(&contact);
                    owner.admit_contact(address, contact);
                }
            });
        }
        Ok(address)
    }

    /// Admits a contact of `address` whose accept is saved, and has it dialed.
    fn admit_contact(&mut self, address: AddressId, contact: ContactId) {
        let found = self.model.contact(contact);
        if !found.is_some_and(|found| found.address() == address) {
            return;
        }
        let saved = self.saved_keys(address);
        let mut keys = self.keys_of(contact);
        keys.retain(|key| saved.contains(key));
        if !keys.is_empty() {
            self.let_in(address, &keys);
            self.wake_talk(contact);
        }
    }

    /// The keys a running host of `address` may be given: those of the contacts whose accept
    /// is saved.
    pub(super) fn saved_keys(&self, address: AddressId) -> HashSet<PeerKey> {
        self.model
            .contacts_of(address)
            .filter(|contact| contact.trust() == TrustState::Accepted)
            .filter(|contact| !self.contacts.unsaved.contains_key(&contact.id()))
            .flat_map(|contact| contact.keys().keys().iter().copied())
            .collect()
    }

    /// The conversation and its outbox stay.
    fn blocked(
        &mut self,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) -> Result<AddressId, ErrorCode> {
        let (address, contact) = self.contact_on(address, contact)?;
        self.cancel_redirect(contact);
        let trust = TrustState::Blocked;
        let changes = self
            .model
            .apply(Command::SetTrust { contact, trust })
            .map_err(|error| ErrorCode::from(&error))?;
        // Fail closed: the host first, also when the block cannot be saved.
        self.contacts.unsaved.remove(&contact);
        let keys = self.keys_of(contact);
        self.shut_out(address, &keys);
        self.hush_talk(contact);
        if !changes.is_empty() {
            self.commit();
        }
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
        self.model
            .apply(Command::RemoveContact { contact })
            .map_err(|error| ErrorCode::from(&error))?;
        self.contacts.unsaved.remove(&contact);
        self.shut_out(address, &keys);
        self.forget_talk(contact);
        self.output.forget_chat((address, contact));
        // The contact and its history go as one revision.
        let mut records = vec![Record::Model(self.model.snapshot())];
        records.extend(self.history.remove(conversation));
        self.append(records);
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
        for &key in keys {
            match host.allow(key) {
                // A closed host admits nobody: its successor starts from the model.
                Ok(()) | Err(AccessError::Closed) => {}
                Err(error) => self.output.error((&error).into()),
            }
        }
    }

    /// Refuses `keys` on the host of `address` and closes the streams they dialed to it.
    fn shut_out(&mut self, address: AddressId, keys: &[PeerKey]) {
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        for &key in keys {
            match host.remove(key) {
                Ok(()) | Err(AccessError::Closed | AccessError::UnknownKey) => {}
                Err(error) => self.output.error((&error).into()),
            }
        }
    }

    fn previewed(
        &self,
        address: &bridge::AddressId,
        chosen: &[bridge::ContactId],
        grouping: Grouping,
    ) -> Result<RotationPreviewView, ErrorCode> {
        let address = AddressId::try_from(address)?;
        let Some(source) = self.model.address(address) else {
            return Err(ErrorCode::UnknownAddress);
        };
        let ids = chosen
            .iter()
            .map(ContactId::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let input = self
            .model
            .rotation_input(address, &ids)
            .map_err(|error| preview(&error))?;
        let (grouping, count) = match grouping {
            Grouping::OneNewKey => (shaar::Grouping::OneNewKey, 1),
            Grouping::PerContact => (shaar::Grouping::PerContact, ids.len()),
            Grouping::Partition(groups) => {
                let groups = groups
                    .iter()
                    .map(|group| self.current_keys(address, group))
                    .collect::<Result<Vec<_>, _>>()?;
                let count = groups.len();
                (shaar::Grouping::Partition(groups), count)
            }
        };
        let targets = vec![RotationTarget::Fresh; count];
        let request = RotationRequest {
            source: source.key(),
            contacts: input.contacts(),
            chosen: input.chosen(),
            grouping,
            targets: &targets,
            bounds: RotationBounds::DEFAULT,
        };
        let plan = plan_rotation(&request).map_err(|error| ErrorCode::from(&error))?;
        let groups: Vec<RotationGroupView> = plan
            .groups()
            .iter()
            .map(|group| RotationGroupView {
                target: RotationTargetCode::Fresh,
                contacts: group
                    .contacts()
                    .iter()
                    .filter_map(|key| {
                        let at = input.chosen().iter().position(|held| held == key)?;
                        chosen.get(at).cloned()
                    })
                    .collect(),
            })
            .collect();
        let mut warnings = Vec::new();
        if groups.iter().any(|group| group.contacts.len() > 1) {
            warnings.push(RotationWarning::SharedKey);
        }
        warnings.extend([
            RotationWarning::OldKeyStaysValid,
            RotationWarning::OfflineWindowSevenDays,
        ]);
        Ok(RotationPreviewView {
            address_id: address.into(),
            groups,
            warnings,
        })
    }

    /// The current keys of a group the page names.
    fn current_keys(
        &self,
        address: AddressId,
        group: &[bridge::ContactId],
    ) -> Result<Vec<PeerKey>, ErrorCode> {
        group
            .iter()
            .map(|member| {
                let member = ContactId::try_from(member)?;
                self.model
                    .contact(member)
                    .filter(|found| found.address() == address)
                    .map(|found| found.keys().current())
                    .ok_or(ErrorCode::UnknownContact)
            })
            .collect()
    }
}

/// The owner without its loop, for the cases that need a host before the lifecycle leaf
/// starts any.
#[cfg(test)]
pub(in crate::runtime) mod probe {
    use std::sync::Arc;

    use shaar::{AllowList, PeerKey};
    use tokio::sync::{mpsc, watch};

    use super::super::{Owner, QrKeys};
    use crate::core::state::AddressId;
    use crate::runtime::data::{Journal, KeyStore, MemoryClock, MemoryPicker, Revision};
    use crate::runtime::net::Net;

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

        /// The keys a host of `address` would be started with now.
        pub(in crate::runtime) fn admitted_keys(&self, address: AddressId) -> Vec<PeerKey> {
            super::admitted_keys(&self.owner.model, address).collect()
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
