//! The hosts of the addresses. One is started, toggled and joined on spawned calls: the owner
//! awaits none of them.

use std::sync::Arc;

use shaar::identity::Identity;
use shaar::{AllowList, ControlError, SdkError, ServingState};
use tokio::sync::watch;

use super::super::output::{Reply, Ticket};
use super::super::{Env, Owner};
use super::retry::Failure;
use super::{Live, Stage};
use crate::bridge::{self, ErrorCode};
use crate::core::state::{AddressId, Command, Model, ModelError, RunState};
use crate::runtime::data::{Journal, KeyStore, StoreError};
use crate::runtime::errors::lasting;
use crate::runtime::net::{Host, Inbox, Net};

/// Most addresses that are starting, up or stopping at one time.
pub(in crate::runtime::owner) const MAX_LIVE_ADDRESSES: usize = 8;

impl<E: Env> Owner<E> {
    pub(in crate::runtime::owner) fn start_address(
        &mut self,
        ticket: Ticket,
        id: &bridge::AddressId,
    ) {
        let address = match known_address(&self.model, id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        let waits = match self.lifecycle.live.get(&address).map(|live| &live.stage) {
            None => false,
            // Tried at once, in the place it holds.
            Some(Stage::Waiting { .. }) => true,
            // Up, or on its way up.
            Some(Stage::Up { .. }) => return self.output.reply(ticket, Reply::Addresses),
            Some(Stage::Starting { stop: false }) => {
                // A failure of this try is told to the one who asked.
                self.lifecycle.retries.remove(&address);
                return self.output.reply(ticket, Reply::Addresses);
            }
            Some(Stage::Starting { .. } | Stage::Stopping { .. }) => {
                return self.output.fail(ticket, ErrorCode::AddressBusy);
            }
        };
        if !self.can_save() {
            return self.output.fail(ticket, ErrorCode::NotSaved);
        }
        let admission = if waits {
            self.admitted_list(address).map(drop)
        } else {
            self.start_admission(address)
        };
        if let Err(code) = admission {
            return self.output.fail(ticket, code);
        }
        self.lifecycle.retries.remove(&address);
        self.set_wanted(address, RunState::Running);
        self.launch_host(address);
        self.output.reply(ticket, Reply::Addresses);
    }

    pub(in crate::runtime::owner) fn pause_address(
        &mut self,
        ticket: Ticket,
        id: &bridge::AddressId,
    ) {
        self.toggle_address(ticket, id, true);
    }

    pub(in crate::runtime::owner) fn resume_address(
        &mut self,
        ticket: Ticket,
        id: &bridge::AddressId,
    ) {
        self.toggle_address(ticket, id, false);
    }

    pub(in crate::runtime::owner) fn stop_address(
        &mut self,
        ticket: Ticket,
        id: &bridge::AddressId,
    ) {
        let address = match known_address(&self.model, id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        self.set_wanted(address, RunState::Stopped);
        self.cancel_retry(address);
        match self.lifecycle.stage_mut(address) {
            // No host is started, or it is stopped when it arrives.
            Some(Stage::Starting { stop }) => {
                *stop = true;
                self.observe_serving(address, ServingState::Stopping);
            }
            Some(Stage::Up { .. }) => self.retire_host(address, false),
            Some(Stage::Stopping { .. } | Stage::Waiting { .. }) | None => {}
        }
        self.output.reply(ticket, Reply::Addresses);
        self.tell_unsaved();
    }

    /// Starts what the loaded model was left running, a paused address as paused.
    pub(in crate::runtime::owner) fn resume_addresses(&mut self) {
        let left: Vec<AddressId> = self
            .model
            .addresses()
            .filter(|found| found.wanted() != RunState::Stopped)
            .map(|found| found.id())
            .collect();
        for address in left {
            self.launch(address);
        }
    }

    /// Starts the host of an address that is down and wanted up.
    pub(in crate::runtime::owner) fn launch(&mut self, address: AddressId) {
        match self.start_admission(address) {
            Ok(()) => self.launch_host(address),
            Err(code) => self.refuse_start(address, Failure::lasting(code)),
        }
    }

    /// Asks every host to stop, at shutdown. What the user wants stays as it is.
    pub(in crate::runtime::owner) fn stop_addresses(&mut self) {
        let live: Vec<AddressId> = self.lifecycle.live.keys().copied().collect();
        for address in live {
            match self.lifecycle.stage_mut(address) {
                Some(Stage::Starting { stop }) => *stop = true,
                Some(Stage::Up { .. }) => self.retire_host(address, false),
                Some(Stage::Waiting { .. }) => {
                    self.lifecycle.live.remove(&address);
                }
                Some(Stage::Stopping { .. }) | None => {}
            }
        }
    }

    /// Records and saves what the user wants of an address.
    pub(super) fn set_wanted(&mut self, address: AddressId, wanted: RunState) {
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
    pub(super) fn observe_serving(&mut self, address: AddressId, serving: ServingState) -> bool {
        // Only an unknown address is refused, and one that is not down is never removed.
        self.model
            .apply(Command::ObserveServing { address, serving })
            .is_ok_and(|changes| !changes.is_empty())
    }

    /// Records it and, when it is news, tells the page.
    pub(super) fn show_serving(&mut self, address: AddressId, serving: ServingState) {
        if self.observe_serving(address, serving) {
            self.output.addresses = true;
        }
    }

    /// Whether one more host of `address` may be started.
    fn start_admission(&self, address: AddressId) -> Result<(), ErrorCode> {
        if self.lifecycle.live.len() + self.lifecycle.reserved >= MAX_LIVE_ADDRESSES {
            return Err(ErrorCode::LimitExceeded);
        }
        self.admitted_list(address).map(drop)
    }

    /// What a host of `address` admits now.
    fn admitted_list(&self, address: AddressId) -> Result<AllowList, ErrorCode> {
        let admitted = AllowList::new(self.admitted(address))
            .map_err(|error| ErrorCode::from(&SdkError::AllowList(error)))?;
        if admitted.len() > self.lifecycle.net.key_capacity() {
            return Err(ErrorCode::LimitExceeded);
        }
        Ok(admitted)
    }

    /// Loads the key on a spawned call; the host is started after it.
    pub(super) fn launch_host(&mut self, address: AddressId) {
        if self.output.waiting.remove(&address) {
            self.output.addresses = true;
        }
        let Some(found) = self.model.address(address) else {
            self.lifecycle.live.remove(&address);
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
                    return Err(Failure::lasting(ErrorCode::Internal));
                }
                KeyStore::load(keys.as_ref(), &label)
                    .await
                    .map_err(|error| {
                        let code = ErrorCode::from(&error);
                        match error {
                            StoreError::Missing => Failure::lasting(code),
                            StoreError::Failed => Failure::passing(code),
                        }
                    })
            },
            || Err(Failure::passing(ErrorCode::Internal)),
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

    fn key_loaded(&mut self, address: AddressId, loaded: Result<Identity, Failure>) {
        if self.start_stopped(address) {
            return;
        }
        let loaded = loaded.and_then(|identity| {
            let admitted = self.admitted_list(address).map_err(Failure::lasting)?;
            Ok((identity, admitted))
        });
        match loaded {
            Ok((identity, admitted)) => self.start_when_saved(address, identity, admitted),
            Err(failure) => self.refuse_start(address, failure),
        }
    }

    /// Starts the host once every key it admits is saved as accepted.
    fn start_when_saved(&mut self, address: AddressId, identity: Identity, admitted: AllowList) {
        self.after_durable(self.revision, move |owner: &mut Self, saved| {
            if owner.start_stopped(address) {
                return;
            }
            if !saved {
                return owner.refuse_start(address, Failure::lasting(ErrorCode::Internal));
            }
            match owner.admitted_list(address) {
                // A key accepted meanwhile is waited for too.
                Ok(now) if now.keys().iter().any(|key| !admitted.contains(key)) => {
                    owner.start_when_saved(address, identity, now);
                }
                Ok(now) => owner.start_host(address, identity, now),
                Err(code) => owner.refuse_start(address, Failure::lasting(code)),
            }
        });
    }

    /// Always paused: the host admits and publishes nothing until it is brought in line
    /// with the model of its arrival and resumed.
    fn start_host(&mut self, address: AddressId, identity: Identity, admitted: AllowList) {
        let places = self.fallback_places(address, &admitted);
        let net = Arc::clone(&self.lifecycle.net);
        let inbox = Inbox::new(address, self.lifecycle.inbound.clone());
        let started_with = admitted.clone();
        let mapping = self.model.router_mapping();
        self.spawn_or(
            async move {
                let started = net
                    .start(identity.clone(), admitted, places, true, mapping, inbox)
                    .await;
                started
                    .map(|host| (identity, host))
                    .map_err(|error| Failure::from(&error))
            },
            || Err(Failure::passing(ErrorCode::Internal)),
            move |owner: &mut Self, started| {
                owner.host_started(address, &started_with, started);
            },
        );
    }

    fn host_started(
        &mut self,
        address: AddressId,
        admitted: &AllowList,
        started: Result<(Identity, <E::Net as Net>::Host), Failure>,
    ) {
        let (identity, host) = match started {
            Ok((identity, host)) => (identity, Arc::new(host)),
            // A stop was asked for, so the failure is of no interest.
            Err(_) if self.start_stopped(address) => return,
            Err(failure) => return self.refuse_start(address, failure),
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
        self.sessions.keep_identity(address, identity);
        let stage = Stage::Up {
            toggle: 0,
            busy: false,
        };
        self.lifecycle.live.insert(address, Live { epoch, stage });
        self.note_up(address);
        self.spawn(ending(status.clone()), move |owner: &mut Self, ()| {
            owner.host_ended(address, epoch);
        });
        self.reconcile_admitted(address, admitted);
        let found = self.model.address(address);
        if found.is_some_and(|found| found.wanted() == RunState::Running) {
            // The page shows the start until the host opens, which is before its record
            // is published and the resume returns.
            self.spawn_toggle(address, false);
            self.spawn(opening(status), move |owner: &mut Self, ()| {
                owner.host_opened(address, epoch);
            });
        } else if serving == ServingState::Paused {
            // A paused address dials nobody by itself.
            self.show_serving(address, serving);
        }
    }

    /// The start's resume has opened the host: it serves, and the user may pause it.
    fn host_opened(&mut self, address: AddressId, epoch: u64) {
        let found = self.model.address(address);
        if found.is_none_or(|found| found.serving() != ServingState::Starting) {
            return;
        }
        match self.lifecycle.live.get_mut(&address) {
            Some(Live {
                epoch: now,
                stage: Stage::Up { busy, .. },
            }) if *now == epoch => *busy = false,
            _ => return,
        }
        let host = self.lifecycle.hosts.get(&address);
        if host.is_some_and(|host| *host.status().borrow() == ServingState::Serving) {
            self.show_serving(address, ServingState::Serving);
            self.wake_address(address);
            self.advance_address(address);
        }
    }

    /// A start that failed or was refused. A passing failure is tried again; after a
    /// lasting one the address stays down until the user asks again.
    fn refuse_start(&mut self, address: AddressId, failure: Failure) {
        self.lifecycle.live.remove(&address);
        if !failure.lasting && self.wanted_up(address) {
            return self.wait_to_retry(address, failure.code);
        }
        self.lifecycle.retries.remove(&address);
        self.set_wanted(address, RunState::Stopped);
        self.show_serving(address, ServingState::Stopped);
        self.output.error(failure.code);
    }

    fn wanted_up(&self, address: AddressId) -> bool {
        let found = self.model.address(address);
        found.is_some_and(|found| found.wanted() != RunState::Stopped)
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
        if pause {
            self.calm_address(address);
        } else {
            self.wake_address(address);
        }
        self.output.reply(ticket, Reply::Addresses);
        self.tell_unsaved();
    }

    /// Spawns the pause or resume of an up host; `false` when none can run now.
    fn spawn_toggle(&mut self, address: AddressId, pause: bool) -> bool {
        let Some(host) = self.lifecycle.hosts.get(&address).cloned() else {
            return false;
        };
        self.lifecycle.toggles += 1;
        let id = self.lifecycle.toggles;
        match self.lifecycle.stage_mut(address) {
            Some(Stage::Up { toggle, busy }) if !*busy => (*toggle, *busy) = (id, true),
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
            move |owner: &mut Self, failed| owner.toggle_done(address, id, pause, failed),
        );
        true
    }

    /// The page then shows what the host does.
    fn toggle_done(&mut self, address: AddressId, id: u64, pause: bool, failed: Option<ErrorCode>) {
        match self.lifecycle.stage_mut(address) {
            // A later one overtook it and speaks for the host.
            Some(Stage::Up { toggle, .. }) if *toggle != id => return,
            Some(Stage::Up { busy, .. }) => *busy = false,
            // The call held the host of an address that was stopped meanwhile.
            _ => return self.join_if_idle(address),
        }
        let Some(host) = self.lifecycle.hosts.get(&address) else {
            return;
        };
        let serving = *host.status().borrow();
        // A host that ends is its watcher's business, and so is its refusal.
        if matches!(serving, ServingState::Serving | ServingState::Paused) {
            let found = self.model.address(address);
            let starting = found.is_some_and(|found| found.serving() == ServingState::Starting);
            self.show_serving(address, serving);
            if let Some(code) = failed {
                self.output.error(code);
            }
            // The contacts of a start were not dialed while it was on its way up. A user's
            // resume has woken them already, and a pause wakes nobody: a dial would show
            // them that the user is here.
            if starting && !pause {
                self.wake_address(address);
            }
            if !pause && serving == ServingState::Serving {
                self.advance_address(address);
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
            self.note_ended(address);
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
        self.lifecycle.given.remove(&address);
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
    pub(in crate::runtime::owner) fn stop_host(&mut self, address: AddressId) {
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
    pub(in crate::runtime::owner) fn join_if_idle(&mut self, address: AddressId) {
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
        self.spawn_or(
            Host::join_observed(alone),
            || (Err(SdkError::Closed), Default::default()),
            move |owner: &mut Self, (joined, batch)| {
                owner.final_requests(address, batch);
                owner.host_joined(address, joined);
                owner.resume_request(address);
            },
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
        // A host that ended by itself comes back, unless a retry cannot heal why.
        if ended && self.wanted_up(address) {
            if !joined.as_ref().is_err_and(lasting) {
                return self.wait_to_retry(address, ErrorCode::Internal);
            }
            self.lifecycle.retries.remove(&address);
            self.set_wanted(address, RunState::Stopped);
        }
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

/// Waits until a paused host opens, or ends.
async fn opening(mut status: watch::Receiver<ServingState>) {
    // A closed watch is a host that is gone.
    let _ = status
        .wait_for(|state| !matches!(state, ServingState::Starting | ServingState::Paused))
        .await;
}

/// Waits until a host begins to end, or is gone.
pub(in crate::runtime::owner) async fn ending(mut status: watch::Receiver<ServingState>) {
    // A closed watch is a host that is gone.
    let _ = status
        .wait_for(|state| matches!(state, ServingState::Stopping | ServingState::Stopped))
        .await;
}
