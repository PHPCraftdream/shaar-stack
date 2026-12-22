//! The addresses of the program: making, naming and removing them, and their lifecycle.
//!
//! An address that is not down is starting, up or stopping; `hosts` holds only those that are
//! up. A host is started, toggled and joined on spawned calls: the owner awaits none of them.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use shaar::identity::Identity;
use shaar::{AccessError, AllowList, ControlError, PeerKey, SdkError, ServingState};
use tokio::sync::{mpsc, watch};

use super::contacts::admitted_keys;
use super::output::{Reply, Ticket};
use super::{Env, Owner};
use crate::bridge::{self, ErrorCode};
use crate::core::DisplayName;
use crate::core::contacts::{ContactId, ConversationId, KeyLabel};
use crate::core::state::{AddressId, Command, MAX_ADDRESSES, Model, ModelError, RunState};
use crate::runtime::data::{Journal, KeyStore, Record, StoreError};
use crate::runtime::net::{Host, Inbound, Inbox, Net};

/// Most addresses that are starting, up or stopping at one time.
const MAX_LIVE_ADDRESSES: usize = 8;

/// An address that is not down.
struct Live<H> {
    /// Which start this is, so that a late word of an earlier host is told apart.
    epoch: u64,
    stage: Stage<H>,
}

enum Stage<H> {
    /// A spawned call loads the key and starts a host that admits `admitted`.
    Starting { admitted: AllowList, stop: bool },
    /// The host is in `hosts`; `toggling` while a pause or resume runs.
    Up { toggling: bool },
    /// The host was asked to stop and is joined once nothing else holds it; `ended` when it
    /// began to end on its own.
    Stopping { host: Option<Arc<H>>, ended: bool },
}

/// What the owner keeps about its addresses beside the model.
pub(super) struct Lifecycle<N: Net> {
    /// The id of the next new address, above every id used in this run.
    next_id: u64,
    /// Keys being made for addresses that are not yet in the model.
    creating: usize,
    pub(super) net: Arc<N>,
    /// The host of every address that is up.
    pub(super) hosts: HashMap<AddressId, Arc<N::Host>>,
    /// Every address that is not down.
    live: HashMap<AddressId, Live<N::Host>>,
    /// Starts made so far.
    starts: u64,
    inbound: mpsc::Sender<Inbound<N::Stream>>,
}

impl<N: Net> Lifecycle<N> {
    pub(super) fn new(net: N, inbound: mpsc::Sender<Inbound<N::Stream>>) -> Self {
        Self {
            next_id: 1,
            creating: 0,
            net: Arc::new(net),
            hosts: HashMap::new(),
            live: HashMap::new(),
            starts: 0,
            inbound,
        }
    }

    pub(super) fn load(&mut self, model: &Model) {
        let last = model.addresses().last().map_or(0, |found| found.id().get());
        self.next_id = last.saturating_add(1);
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
        if let Some(key_label) = key_label {
            self.after_durable(revision, move |owner: &mut Self, saved| {
                if saved {
                    owner.delete_key(key_label);
                }
            });
        }
    }

    fn delete_key(&mut self, key_label: KeyLabel) {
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

    pub(super) fn start_address(&mut self, ticket: Ticket, id: &bridge::AddressId) {
        let address = match known_address(&self.model, id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        match self.lifecycle.live.get(&address).map(|live| &live.stage) {
            None => {}
            // Up, or on its way up.
            Some(Stage::Up { .. } | Stage::Starting { stop: false, .. }) => {
                return self.output.reply(ticket, Reply::Addresses);
            }
            Some(Stage::Starting { .. } | Stage::Stopping { .. }) => {
                return self.output.fail(ticket, ErrorCode::AddressBusy);
            }
        }
        if !self.can_save() {
            return self.output.fail(ticket, (&StoreError::Failed).into());
        }
        let admitted = match self.start_admission(address) {
            Ok(admitted) => admitted,
            Err(code) => return self.output.fail(ticket, code),
        };
        self.set_wanted(address, RunState::Running);
        self.launch_host(address, admitted);
        self.output.reply(ticket, Reply::Addresses);
    }

    pub(super) fn pause_address(&mut self, ticket: Ticket, id: &bridge::AddressId) {
        self.toggle_address(ticket, id, true);
    }

    pub(super) fn resume_address(&mut self, ticket: Ticket, id: &bridge::AddressId) {
        self.toggle_address(ticket, id, false);
    }

    pub(super) fn stop_address(&mut self, ticket: Ticket, id: &bridge::AddressId) {
        let address = match known_address(&self.model, id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        self.set_wanted(address, RunState::Stopped);
        match self
            .lifecycle
            .live
            .get_mut(&address)
            .map(|live| &mut live.stage)
        {
            // Its host is stopped when it arrives.
            Some(Stage::Starting { stop, .. }) => {
                *stop = true;
                self.observe_serving(address, ServingState::Stopping);
            }
            Some(Stage::Up { .. }) => self.retire_host(address, false),
            Some(Stage::Stopping { .. }) | None => {}
        }
        self.output.reply(ticket, Reply::Addresses);
    }

    /// Starts what the loaded model was left running, a paused address as paused.
    pub(super) fn resume_addresses(&mut self) {
        let left: Vec<AddressId> = self
            .model
            .addresses()
            .filter(|found| found.wanted() != RunState::Stopped)
            .map(|found| found.id())
            .collect();
        for address in left {
            match self.start_admission(address) {
                Ok(admitted) => self.launch_host(address, admitted),
                Err(code) => self.refuse_start(address, code),
            }
        }
    }

    /// Asks every host to stop, at shutdown. What the user wants stays as it is.
    pub(super) fn stop_addresses(&mut self) {
        let live: Vec<AddressId> = self.lifecycle.live.keys().copied().collect();
        for address in live {
            match self
                .lifecycle
                .live
                .get_mut(&address)
                .map(|live| &mut live.stage)
            {
                Some(Stage::Starting { stop, .. }) => *stop = true,
                Some(Stage::Up { .. }) => self.retire_host(address, false),
                Some(Stage::Stopping { .. }) | None => {}
            }
        }
    }

    /// Records and saves what the user wants of an address.
    fn set_wanted(&mut self, address: AddressId, wanted: RunState) {
        let command = Command::SetWanted { address, wanted };
        if self
            .model
            .apply(command)
            .is_ok_and(|changes| !changes.is_empty())
        {
            self.commit();
        }
    }

    /// Records what the host of an address does; it is not saved.
    fn observe_serving(&mut self, address: AddressId, serving: ServingState) {
        // Only an unknown address is refused, and one that is not down is never removed.
        let _ = self
            .model
            .apply(Command::ObserveServing { address, serving });
    }

    /// What a host of `address` admits, when one more may be started.
    fn start_admission(&self, address: AddressId) -> Result<AllowList, ErrorCode> {
        if self.lifecycle.live.len() >= MAX_LIVE_ADDRESSES {
            return Err(ErrorCode::LimitExceeded);
        }
        let admitted = AllowList::new(admitted_keys(&self.model, address))
            .map_err(|error| ErrorCode::from(&SdkError::AllowList(error)))?;
        if admitted.len() > self.lifecycle.net.key_capacity() {
            return Err(ErrorCode::LimitExceeded);
        }
        Ok(admitted)
    }

    /// Loads the key and starts a host on a spawned call.
    fn launch_host(&mut self, address: AddressId, admitted: AllowList) {
        let Some(found) = self.model.address(address) else {
            return;
        };
        let label = found.key_label().clone();
        let paused = found.wanted() == RunState::Paused;
        self.lifecycle.starts += 1;
        let epoch = self.lifecycle.starts;
        let stage = Stage::Starting {
            admitted: admitted.clone(),
            stop: false,
        };
        self.lifecycle.live.insert(address, Live { epoch, stage });
        self.observe_serving(address, ServingState::Starting);

        let net = Arc::clone(&self.lifecycle.net);
        let keys = Arc::clone(&self.keys);
        let inbox = Inbox::new(address, self.lifecycle.inbound.clone());
        let mut durable = self.journal.durable();
        let revision = self.revision;
        self.spawn(
            async move {
                // An accept is saved before its key is admitted.
                if durable.wait_for(|saved| *saved >= revision).await.is_err() {
                    return Err(ErrorCode::Internal);
                }
                let identity = KeyStore::load(keys.as_ref(), &label)
                    .await
                    .map_err(|error| ErrorCode::from(&error))?;
                let started = net.start(identity.clone(), admitted, paused, inbox).await;
                started
                    .map(|host| (identity, host))
                    .map_err(|error| ErrorCode::from(&error))
            },
            move |owner: &mut Self, started| owner.host_started(address, started),
        );
    }

    fn host_started(
        &mut self,
        address: AddressId,
        started: Result<(Identity, <E::Net as Net>::Host), ErrorCode>,
    ) {
        let Some(Live {
            epoch,
            stage: Stage::Starting { admitted, stop },
        }) = self.lifecycle.live.remove(&address)
        else {
            return;
        };
        let (identity, host) = match started {
            Ok((identity, host)) => (identity, Arc::new(host)),
            // A stop was asked for, so the failure is of no interest.
            Err(_) if stop => return self.mark_down(address),
            Err(code) => return self.refuse_start(address, code),
        };
        if stop {
            host.request_stop();
            let stage = Stage::Stopping {
                host: Some(host),
                ended: false,
            };
            self.lifecycle.live.insert(address, Live { epoch, stage });
            return self.join_if_idle(address);
        }
        let status = host.status();
        let serving = *status.borrow();
        self.lifecycle.hosts.insert(address, host);
        self.sessions.keep_identity(address, identity);
        let stage = Stage::Up { toggling: false };
        self.lifecycle.live.insert(address, Live { epoch, stage });
        // A host that has already ended is left to its watcher.
        if matches!(serving, ServingState::Serving | ServingState::Paused) {
            self.observe_serving(address, serving);
            self.output.addresses = true;
        }
        self.spawn(ending(status), move |owner: &mut Self, ()| {
            owner.host_ended(address, epoch);
        });
        self.reconcile_admitted(address, &admitted);
        self.wake_address(address);
    }

    fn mark_down(&mut self, address: AddressId) {
        self.observe_serving(address, ServingState::Stopped);
        self.output.addresses = true;
    }

    /// A start that failed or was refused: the address stays down until the user asks again.
    fn refuse_start(&mut self, address: AddressId, code: ErrorCode) {
        self.set_wanted(address, RunState::Stopped);
        self.mark_down(address);
        self.output.error(code);
    }

    /// Brings a new host in line with contacts that changed while it started: a key that is
    /// no longer accepted goes at once, a new one is admitted once that is saved.
    pub(super) fn reconcile_admitted(&mut self, address: AddressId, admitted: &AllowList) {
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        let accepted: HashSet<PeerKey> = admitted_keys(&self.model, address).collect();
        for &key in admitted.keys() {
            if !accepted.contains(&key) {
                // It fails only on a host that admits nobody any more.
                let _ = host.remove(key);
            }
        }
        let added: Vec<PeerKey> = accepted
            .into_iter()
            .filter(|key| !admitted.contains(key))
            .collect();
        if !added.is_empty() {
            self.after_durable(self.revision, move |owner: &mut Self, saved| {
                if saved {
                    owner.admit_added(address, added);
                }
            });
        }
    }

    fn admit_added(&mut self, address: AddressId, added: Vec<PeerKey>) {
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        let accepted: HashSet<PeerKey> = admitted_keys(&self.model, address).collect();
        for key in added.into_iter().filter(|key| accepted.contains(key)) {
            match host.allow(key) {
                // The end of a host is reported by its watcher.
                Ok(()) | Err(AccessError::Closed) => {}
                Err(error) => self.output.error((&error).into()),
            }
        }
    }

    /// Pauses or resumes an up address, one call at a time.
    fn toggle_address(&mut self, ticket: Ticket, id: &bridge::AddressId, pause: bool) {
        let address = match known_address(&self.model, id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return self.output.fail(ticket, ErrorCode::AddressBusy);
        };
        match self
            .lifecycle
            .live
            .get_mut(&address)
            .map(|live| &mut live.stage)
        {
            Some(Stage::Up { toggling }) if !*toggling => *toggling = true,
            _ => return self.output.fail(ticket, ErrorCode::AddressBusy),
        }
        let (wanted, serving) = if pause {
            (RunState::Paused, ServingState::Paused)
        } else {
            (RunState::Running, ServingState::Serving)
        };
        self.set_wanted(address, wanted);
        self.observe_serving(address, serving);
        let status = host.status();
        self.spawn(
            async move {
                tokio::select! {
                    toggled = async {
                        if pause { host.pause().await } else { host.resume().await }
                    } => toggled,
                    // A host asked to stop gives up the call, so that it can be joined.
                    () = ending(status) => Ok(()),
                }
            },
            move |owner: &mut Self, toggled| owner.toggle_done(address, toggled),
        );
        if !pause {
            self.wake_address(address);
        }
        self.output.reply(ticket, Reply::Addresses);
    }

    fn toggle_done(&mut self, address: AddressId, toggled: Result<(), ControlError>) {
        match self
            .lifecycle
            .live
            .get_mut(&address)
            .map(|live| &mut live.stage)
        {
            Some(Stage::Up { toggling }) => {
                *toggling = false;
                if let Err(error) = toggled
                    && let Ok(code) = ErrorCode::try_from(&error)
                {
                    self.output.error(code);
                }
            }
            // The call held the host of an address that was stopped meanwhile.
            _ => self.join_if_idle(address),
        }
    }

    /// The watcher's word. A host that was asked to stop is not up any more: nothing to do.
    fn host_ended(&mut self, address: AddressId, epoch: u64) {
        let up = self
            .lifecycle
            .live
            .get(&address)
            .is_some_and(|live| live.epoch == epoch && matches!(live.stage, Stage::Up { .. }));
        if up {
            self.set_wanted(address, RunState::Stopped);
            self.retire_host(address, true);
        }
    }

    /// Takes the host of an up address out of use, asks it to stop and joins it.
    fn retire_host(&mut self, address: AddressId, ended: bool) {
        self.leave_address(address);
        let Some(host) = self.lifecycle.hosts.remove(&address) else {
            return;
        };
        if let Some(live) = self.lifecycle.live.get_mut(&address) {
            live.stage = Stage::Stopping {
                host: Some(host),
                ended,
            };
        }
        self.observe_serving(address, ServingState::Stopping);
        self.stop_host(address);
    }

    /// Asks the host of a stopping address to stop, once its sessions have said goodbye,
    /// and joins it.
    pub(super) fn stop_host(&mut self, address: AddressId) {
        if self.sessions.live_on(address) {
            return;
        }
        if let Some(Live {
            stage: Stage::Stopping {
                host: Some(host), ..
            },
            ..
        }) = self.lifecycle.live.get(&address)
        {
            host.request_stop();
        }
        self.join_if_idle(address);
    }

    /// Joins the host of a stopping address once the owner alone holds it and no session
    /// runs on it. Whoever held a clone of it calls this when done.
    pub(super) fn join_if_idle(&mut self, address: AddressId) {
        if self.sessions.live_on(address) {
            return;
        }
        let Some(Live {
            stage: Stage::Stopping { host, .. },
            ..
        }) = self.lifecycle.live.get_mut(&address)
        else {
            return;
        };
        let Some(shared) = host.take() else {
            return;
        };
        let alone = match Arc::try_unwrap(shared) {
            Ok(alone) => alone,
            Err(shared) => {
                *host = Some(shared);
                return;
            }
        };
        self.spawn(
            async move { Host::join(alone).await },
            move |owner: &mut Self, joined| owner.host_joined(address, joined),
        );
    }

    fn host_joined(&mut self, address: AddressId, joined: Result<(), SdkError>) {
        let ended = matches!(
            self.lifecycle.live.remove(&address),
            Some(Live {
                stage: Stage::Stopping { ended: true, .. },
                ..
            })
        );
        self.mark_down(address);
        if ended || joined.is_err() {
            self.output.error(ErrorCode::Internal);
        }
    }
}

/// The address a page id names.
fn known_address(model: &Model, id: &bridge::AddressId) -> Result<AddressId, ErrorCode> {
    let address = AddressId::try_from(id)?;
    if model.address(address).is_none() {
        return Err((&ModelError::UnknownAddress(address)).into());
    }
    Ok(address)
}

/// Waits until a host begins to end, or is gone.
async fn ending(mut status: watch::Receiver<ServingState>) {
    // A closed watch is a host that is gone.
    let _ = status
        .wait_for(|state| matches!(state, ServingState::Stopping | ServingState::Stopped))
        .await;
}
