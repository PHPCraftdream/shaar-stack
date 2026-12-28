//! The addresses of the program: making, naming and removing them, and their lifecycle.
//!
//! An address that is not down is starting, up, stopping or waiting to be tried again;
//! `hosts` holds only those that are up.

mod hosts;
pub(super) mod requests;
mod retry;

pub(super) use hosts::{MAX_LIVE_ADDRESSES, ending};

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use shaar::PeerKey;
use shaar::identity::Identity;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::output::{Reply, Ticket};
use super::{Env, Owner};
use crate::bridge;
use crate::core::DisplayName;
use crate::core::contacts::{ContactId, ConversationId, KeyLabel};
use crate::core::state::{AddressId, Command, MAX_ADDRESSES, Model, ModelError};
use crate::runtime::data::{KeyStore, Record, StoreError};
use crate::runtime::net::{Inbound, Net};

/// An address that is not down.
struct Live<H> {
    /// Which start this is, so that a late word of an earlier host is told apart.
    epoch: u64,
    stage: Stage<H>,
}

enum Stage<H> {
    /// The key is being loaded or the host started; `stop` once that is no longer wanted.
    Starting { stop: bool },
    /// The host is in `hosts`. The pause or resume numbered `toggle` is the latest one, and
    /// while `busy` another is refused; a start's resume is busy only until the host opens.
    Up { toggle: u64, busy: bool },
    /// The host was asked to stop and is joined once nothing else holds it; `ended` when it
    /// began to end on its own.
    Stopping { host: Option<Arc<H>>, ended: bool },
    /// Down for a passing reason; tried again at `due`.
    Waiting { due: Instant },
}

/// What the owner keeps about its addresses beside the model.
pub(super) struct Lifecycle<N: Net> {
    /// The id of the next new address, above every id used in this run.
    pub(super) next_id: u64,
    /// Keys being made for addresses that are not yet in the model.
    pub(super) creating: usize,
    /// Places among the running addresses that a start of a key change keeps.
    pub(super) reserved: usize,
    pub(super) net: Arc<N>,
    /// The host of every address that is up.
    pub(super) hosts: HashMap<AddressId, Arc<N::Host>>,
    /// The keys each up host was given to admit and has not lost since.
    pub(super) given: HashMap<AddressId, BTreeSet<PeerKey>>,
    /// Every address that is not down.
    live: HashMap<AddressId, Live<N::Host>>,
    /// Starts made so far.
    starts: u64,
    /// Likewise for pauses and resumes.
    toggles: u64,
    /// The failures of addresses that are tried again.
    retries: HashMap<AddressId, retry::Retry>,
    inbound: mpsc::Sender<Inbound<N::Stream>>,
}

impl<N: Net> Lifecycle<N> {
    pub(super) fn new(net: N, inbound: mpsc::Sender<Inbound<N::Stream>>) -> Self {
        Self {
            next_id: 1,
            creating: 0,
            reserved: 0,
            net: Arc::new(net),
            hosts: HashMap::new(),
            given: HashMap::new(),
            live: HashMap::new(),
            starts: 0,
            toggles: 0,
            retries: HashMap::new(),
            inbound,
        }
    }

    /// How many addresses are starting, up, stopping or waiting.
    pub(super) fn live_count(&self) -> usize {
        self.live.len()
    }

    pub(super) fn load(&mut self, model: &Model) {
        let last = model.addresses().last().map_or(0, |found| found.id().get());
        self.next_id = last.saturating_add(1);
    }

    fn stage_mut(&mut self, address: AddressId) -> Option<&mut Stage<N::Host>> {
        self.live.get_mut(&address).map(|live| &mut live.stage)
    }
}

impl<E: Env> Owner<E> {
    /// The key is stored first, then the address that names it.
    pub(super) fn create_address(&mut self, ticket: Ticket, name: DisplayName) {
        if !self.can_save() {
            return self.output.fail(ticket, (&StoreError::Failed).into());
        }
        // Checked before a key is made: the model would refuse the address after it.
        if self.model.addresses().count() + self.lifecycle.creating >= MAX_ADDRESSES {
            return self
                .output
                .fail(ticket, (&ModelError::TooManyAddresses).into());
        }
        self.lifecycle.creating += 1;
        let keys = Arc::clone(&self.keys);
        self.spawn(
            async move { KeyStore::create(keys.as_ref()).await },
            move |owner: &mut Self, made| owner.address_created(ticket, name, made),
        );
    }

    fn address_created(
        &mut self,
        ticket: Ticket,
        name: DisplayName,
        made: Result<(KeyLabel, Identity), StoreError>,
    ) {
        self.lifecycle.creating -= 1;
        let (key_label, identity) = match made {
            Ok(made) => made,
            Err(error) => return self.output.fail(ticket, (&error).into()),
        };
        let id = AddressId::new(self.lifecycle.next_id);
        let key = PeerKey::of(&identity);
        if self.requests.reserves(key) {
            self.delete_key(key_label);
            return self.output.fail(ticket, bridge::ErrorCode::ContactBusy);
        }
        let added = self.model.apply(Command::AddAddress {
            id,
            label: name,
            key,
            key_label: key_label.clone(),
        });
        if let Err(error) = added {
            self.output.fail(ticket, (&error).into());
            // A label that an address already uses holds that address's key.
            let used = self
                .model
                .addresses()
                .any(|own| own.key_label() == &key_label);
            if !used {
                self.delete_key(key_label);
            }
            return;
        }
        self.lifecycle.next_id = self.lifecycle.next_id.saturating_add(1);
        self.commit();
        self.qr.send_modify(|keys| {
            keys.insert(id, key);
        });
        self.output.reply(ticket, Reply::Addresses);
        self.output.contacts.insert(id);
    }

    pub(super) fn rename_address(
        &mut self,
        ticket: Ticket,
        id: &bridge::AddressId,
        label: DisplayName,
    ) {
        let address = match AddressId::try_from(id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        match self.model.apply(Command::RenameAddress { address, label }) {
            Ok(changes) => {
                if !changes.is_empty() {
                    self.commit();
                }
                self.output.reply(ticket, Reply::Addresses);
            }
            Err(error) => self.output.fail(ticket, (&error).into()),
        }
    }

    /// The setting of the program; it reaches the addresses started from now on.
    pub(super) fn set_router_mapping(&mut self, ticket: Ticket, on: bool) {
        match self.model.apply(Command::SetRouterMapping { on }) {
            Ok(changes) => {
                if !changes.is_empty() {
                    self.commit();
                }
                self.output.reply(ticket, Reply::Addresses);
            }
            Err(error) => self.output.fail(ticket, (&error).into()),
        }
    }

    /// Removes a stopped address with its contacts and histories. Its key is deleted only
    /// once the removal is durable, so no saved address is ever left without one.
    pub(super) fn remove_address(&mut self, ticket: Ticket, id: &bridge::AddressId) {
        let address = match AddressId::try_from(id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        let key_label = self
            .model
            .address(address)
            .map(|found| found.key_label().clone());
        let contacts: Vec<(ContactId, ConversationId)> = self
            .model
            .contacts_of(address)
            .map(|contact| (contact.id(), contact.conversation()))
            .collect();
        self.drop_waiting(address);
        if let Err(error) = self.model.apply(Command::RemoveAddress { address }) {
            return self.output.fail(ticket, (&error).into());
        }
        let mut records = vec![Record::Model(self.model.snapshot())];
        records.extend(
            contacts
                .iter()
                .filter_map(|&(_, conversation)| self.history.remove(conversation)),
        );
        let revision = self.append(records);
        self.qr.send_modify(|keys| {
            keys.remove(&address);
        });
        self.output.forget_address(address);
        for (contact, _) in contacts {
            self.forget_talk(contact);
        }
        self.output.reply(ticket, Reply::Addresses);
        // Its rotations end, and its keys leave the hosts that were to take its contacts.
        self.rotations_changed();
        if let Some(key_label) = key_label {
            self.after_durable(revision, move |owner: &mut Self, saved| {
                if saved {
                    owner.delete_key(key_label);
                }
            });
        }
    }

    pub(super) fn delete_key(&mut self, key_label: KeyLabel) {
        let keys = Arc::clone(&self.keys);
        self.spawn(
            async move { KeyStore::delete(keys.as_ref(), &key_label).await },
            |owner: &mut Self, deleted| {
                if let Err(error) = deleted {
                    owner.output.error((&error).into());
                }
            },
        );
    }
}
