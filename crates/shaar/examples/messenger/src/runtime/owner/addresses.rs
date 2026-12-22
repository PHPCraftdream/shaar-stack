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
    /// The key is being loaded or the host started; `stop` once that is no longer wanted.
    Starting { stop: bool },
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
            Some(Stage::Up { .. } | Stage::Starting { stop: false }) => {
                return self.output.reply(ticket, Reply::Addresses);
            }
            Some(Stage::Starting { .. } | Stage::Stopping { .. }) => {
                return self.output.fail(ticket, ErrorCode::AddressBusy);
            }
        }
        if !self.can_save() {
            return self.output.fail(ticket, (&StoreError::Failed).into());
        }
        if let Err(code) = self.start_admission(address) {
            return self.output.fail(ticket, code);
        }
        self.set_wanted(address, RunState::Running);
        self.launch_host(address);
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
        match self.lifecycle.stage_mut(address) {
            // No host is started, or it is stopped when it arrives.
            Some(Stage::Starting { stop }) => {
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
                Ok(()) => self.launch_host(address),
                Err(code) => self.refuse_start(address, code),
            }
        }
    }

    /// Asks every host to stop, at shutdown. What the user wants stays as it is.
    pub(super) fn stop_addresses(&mut self) {
        let live: Vec<AddressId> = self.lifecycle.live.keys().copied().collect();
        for address in live {
            match self.lifecycle.stage_mut(address) {
                Some(Stage::Starting { stop }) => *stop = true,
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

    /// Records what the host of an address does; it is not saved. `true` when that is news.
    fn observe_serving(&mut self, address: AddressId, serving: ServingState) -> bool {
        // Only an unknown address is refused, and one that is not down is never removed.
        self.model
            .apply(Command::ObserveServing { address, serving })
            .is_ok_and(|changes| !changes.is_empty())
    }

    /// Records it and, when it is news, tells the page.
    fn show_serving(&mut self, address: AddressId, serving: ServingState) {
        if self.observe_serving(address, serving) {
            self.output.addresses = true;
        }
    }

    /// Whether one more host of `address` may be started.
    fn start_admission(&self, address: AddressId) -> Result<(), ErrorCode> {
        if self.lifecycle.live.len() >= MAX_LIVE_ADDRESSES {
            return Err(ErrorCode::LimitExceeded);
        }
        self.admitted_list(address).map(drop)
    }

    /// What a host of `address` admits now.
    fn admitted_list(&self, address: AddressId) -> Result<AllowList, ErrorCode> {
        let admitted = AllowList::new(admitted_keys(&self.model, address))
            .map_err(|error| ErrorCode::from(&SdkError::AllowList(error)))?;
        if admitted.len() > self.lifecycle.net.key_capacity() {
            return Err(ErrorCode::LimitExceeded);
        }
        Ok(admitted)
    }

    /// Loads the key on a spawned call; the host is started after it.
    fn launch_host(&mut self, address: AddressId) {
        let Some(found) = self.model.address(address) else {
            return;
        };
        let label = found.key_label().clone();
        self.lifecycle.starts += 1;
        let epoch = self.lifecycle.starts;
        let stage = Stage::Starting { stop: false };
        self.lifecycle.live.insert(address, Live { epoch, stage });
        self.observe_serving(address, ServingState::Starting);

        let keys = Arc::clone(&self.keys);
        let mut durable = self.journal.durable();
        let revision = self.revision;
        self.spawn_or(
            async move {
                if durable.wait_for(|saved| *saved >= revision).await.is_err() {
                    return Err(ErrorCode::Internal);
                }
                KeyStore::load(keys.as_ref(), &label)
                    .await
                    .map_err(|error| ErrorCode::from(&error))
            },
            || Err(ErrorCode::Internal),
            move |owner: &mut Self, loaded| owner.key_loaded(address, loaded),
        );
    }

    /// Ends a start that was stopped before its host came; `true` when it was.
    fn start_stopped(&mut self, address: AddressId) -> bool {
        let stopped = matches!(
            self.lifecycle.stage_mut(address),
            Some(Stage::Starting { stop: true })
        );
        if stopped {
            self.lifecycle.live.remove(&address);
            self.show_serving(address, ServingState::Stopped);
        }
        stopped
    }

    fn key_loaded(&mut self, address: AddressId, loaded: Result<Identity, ErrorCode>) {
        if self.start_stopped(address) {
            return;
        }
        match loaded.and_then(|identity| Ok((identity, self.admitted_list(address)?))) {
            Ok((identity, admitted)) => self.start_when_saved(address, identity, admitted),
            Err(code) => self.refuse_start(address, code),
        }
    }

    /// Starts the host once every key it admits is saved as accepted.
    fn start_when_saved(&mut self, address: AddressId, identity: Identity, admitted: AllowList) {
        self.after_durable(self.revision, move |owner: &mut Self, saved| {
            if owner.start_stopped(address) {
                return;
            }
            if !saved {
                return owner.refuse_start(address, ErrorCode::Internal);
            }
            match owner.admitted_list(address) {
                // A key accepted meanwhile is waited for too.
                Ok(now) if now.keys().iter().any(|key| !admitted.contains(key)) => {
                    owner.start_when_saved(address, identity, now);
                }
                Ok(now) => owner.start_host(address, identity, now),
                Err(code) => owner.refuse_start(address, code),
            }
        });
    }

    /// Always paused: the host admits and publishes nothing until it is brought in line
    /// with the model of its arrival and resumed.
    fn start_host(&mut self, address: AddressId, identity: Identity, admitted: AllowList) {
        let net = Arc::clone(&self.lifecycle.net);
        let inbox = Inbox::new(address, self.lifecycle.inbound.clone());
        let started_with = admitted.clone();
        self.spawn_or(
            async move {
                let started = net.start(identity, admitted, true, inbox).await;
                started.map_err(|error| ErrorCode::from(&error))
            },
            || Err(ErrorCode::Internal),
            move |owner: &mut Self, started| {
                owner.host_started(address, &started_with, started);
            },
        );
    }

    fn host_started(
        &mut self,
        address: AddressId,
        admitted: &AllowList,
        started: Result<<E::Net as Net>::Host, ErrorCode>,
    ) {
        let host = match started {
            Ok(host) => Arc::new(host),
            // A stop was asked for, so the failure is of no interest.
            Err(_) if self.start_stopped(address) => return,
            Err(code) => return self.refuse_start(address, code),
        };
        let Some(Live {
            epoch,
            stage: Stage::Starting { stop },
        }) = self.lifecycle.live.remove(&address)
        else {
            return;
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
        let stage = Stage::Up { toggling: false };
        self.lifecycle.live.insert(address, Live { epoch, stage });
        self.spawn(ending(status), move |owner: &mut Self, ()| {
            owner.host_ended(address, epoch);
        });
        self.reconcile_admitted(address, admitted);
        let found = self.model.address(address);
        if found.is_some_and(|found| found.wanted() == RunState::Running) {
            // The page shows the start until the resume is over.
            self.spawn_toggle(address, false);
        } else if serving == ServingState::Paused {
            self.show_serving(address, serving);
        }
        self.wake_address(address);
    }

    /// A start that failed or was refused: the address stays down until the user asks again.
    fn refuse_start(&mut self, address: AddressId, code: ErrorCode) {
        self.lifecycle.live.remove(&address);
        self.set_wanted(address, RunState::Stopped);
        self.show_serving(address, ServingState::Stopped);
        self.output.error(code);
    }

    /// Brings a new host in line with contacts that changed while it started: a key that is
    /// no longer accepted goes at once, a new one is admitted once that is saved.
    pub(super) fn reconcile_admitted(&mut self, address: AddressId, admitted: &AllowList) {
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        let accepted: HashSet<PeerKey> = admitted_keys(&self.model, address).collect();
        // A key whose accept is not saved goes too: that accept admits it once it is.
        let saved = self.saved_keys(address);
        for &key in admitted.keys() {
            if !saved.contains(&key) {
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
        if !self.spawn_toggle(address, pause) {
            return self.output.fail(ticket, ErrorCode::AddressBusy);
        }
        let (wanted, serving) = if pause {
            (RunState::Paused, ServingState::Paused)
        } else {
            (RunState::Running, ServingState::Serving)
        };
        self.set_wanted(address, wanted);
        self.observe_serving(address, serving);
        if !pause {
            self.wake_address(address);
        }
        self.output.reply(ticket, Reply::Addresses);
    }

    /// Spawns the pause or resume of an up host; `false` when none can run now.
    fn spawn_toggle(&mut self, address: AddressId, pause: bool) -> bool {
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return false;
        };
        match self.lifecycle.stage_mut(address) {
            Some(Stage::Up { toggling }) if !*toggling => *toggling = true,
            _ => return false,
        }
        let status = host.status();
        self.spawn_or(
            async move {
                let toggled: Result<(), ControlError> = tokio::select! {
                    toggled = async {
                        if pause { host.pause().await } else { host.resume().await }
                    } => toggled,
                    // A host asked to stop gives up the call, so that it can be joined.
                    () = ending(status) => Ok(()),
                };
                toggled
                    .err()
                    .and_then(|error| ErrorCode::try_from(&error).ok())
            },
            || Some(ErrorCode::Internal),
            move |owner: &mut Self, failed| owner.toggle_done(address, failed),
        );
        true
    }

    /// The page then shows what the host does.
    fn toggle_done(&mut self, address: AddressId, failed: Option<ErrorCode>) {
        match self.lifecycle.stage_mut(address) {
            Some(Stage::Up { toggling }) => *toggling = false,
            // The call held the host of an address that was stopped meanwhile.
            _ => return self.join_if_idle(address),
        }
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        let serving = *host.status().borrow();
        // A host that ends is its watcher's business, and so is its refusal.
        if matches!(serving, ServingState::Serving | ServingState::Paused) {
            self.show_serving(address, serving);
            if let Some(code) = failed {
                self.output.error(code);
            }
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
            // Told before the join, which may wait for other holders of the host.
            self.output.addresses = true;
        }
    }

    /// Takes the host of an up address out of use, asks it to stop and joins it.
    fn retire_host(&mut self, address: AddressId, ended: bool) {
        self.leave_address(address);
        let Some(host) = self.lifecycle.hosts.remove(&address) else {
            return;
        };
        host.request_stop();
        if let Some(live) = self.lifecycle.live.get_mut(&address) {
            live.stage = Stage::Stopping {
                host: Some(host),
                ended,
            };
        }
        self.observe_serving(address, ServingState::Stopping);
        self.join_if_idle(address);
    }

    /// Joins the host of a stopping address once the owner alone holds it. Whoever held a
    /// clone of it calls this when done.
    pub(super) fn join_if_idle(&mut self, address: AddressId) {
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
        self.spawn_or(
            async move { Host::join(alone).await },
            || Err(SdkError::Closed),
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
        self.show_serving(address, ServingState::Stopped);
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
