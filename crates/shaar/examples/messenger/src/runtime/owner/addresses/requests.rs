//! Local request inbox. Only the recipient can turn a row into a contact.

use std::collections::{BTreeMap, BTreeSet};

use tokio::sync::oneshot;

use shaar::PeerKey;

use super::super::output::{Reply, Ticket};
use super::super::{Command, Env, ErrorCode, MAX_UNSAVED, Model, OWN_UNSAVED, Owner, Record};
use crate::bridge::{EventBody, KeyHex, RequestRowView, RequestsView};
use crate::core::contacts::{ContactId, ConversationId};
use crate::core::state::{AddressId, ModelError, RequestRow};
use crate::runtime::data::Revision;
use crate::runtime::net::{Host, Progress};
use crate::runtime::{RequestAction, RequestReply, RequestView};

/// Where an inbox answer goes: the window's `Requests` channel, or the ticket of
/// a page command, which the owner writes through its output queue.
pub(in crate::runtime::owner) enum Answer {
    Oneshot(oneshot::Sender<RequestReply>),
    Page(Ticket),
}

impl From<oneshot::Sender<RequestReply>> for Answer {
    fn from(reply: oneshot::Sender<RequestReply>) -> Self {
        Self::Oneshot(reply)
    }
}

impl From<Ticket> for Answer {
    fn from(ticket: Ticket) -> Self {
        Self::Page(ticket)
    }
}

#[derive(Default)]
struct Exclusions {
    rotating: BTreeSet<PeerKey>,
    local: BTreeSet<(PeerKey, PeerKey)>,
}

#[derive(Default)]
struct Loss {
    full: u64,
    overflow: u64,
}

#[derive(Default)]
pub(in crate::runtime::owner) struct State {
    /// Acceptances in flight, counted by address: several accepts may wait
    /// for their saves at once, on the same address too. Each entry ends when
    /// every acceptance of the address is durable or has failed for good.
    pub(in crate::runtime::owner) accepting: BTreeMap<AddressId, usize>,
    pub(in crate::runtime::owner) closing: bool,
    // One edit per retiring address, with where its answer goes; reads remain available.
    after_drain: BTreeMap<AddressId, (AddressId, RequestAction, Answer)>,
    /// Acceptances whose save the writer could not confirm. The frame may or
    /// may not be in the saved state: nothing is rolled back, and the key may
    /// come back as an accepted contact after a restart.
    pub(in crate::runtime::owner) uncertain: BTreeSet<(AddressId, PeerKey)>,
    loss: BTreeMap<AddressId, Loss>,
    known: BTreeSet<PeerKey>,
    spent: BTreeSet<PeerKey>,
}

impl State {
    /// Whether an acceptance is still waiting for its save, or a save was
    /// never confirmed: keys may not be exported while it is.
    pub(in crate::runtime::owner) fn acceptance_pending(&self) -> bool {
        !self.accepting.is_empty() || !self.uncertain.is_empty()
    }

    // Rebuilt only alongside a whole-model write, never on the observer path.
    pub(in crate::runtime::owner) fn index(&mut self, model: &Model) {
        self.loss.retain(|id, _| model.address(*id).is_some());
        self.known.clear();
        self.spent.clear();
        for contact in model.raw_contacts() {
            self.known.extend(contact.keys().keys().iter().copied());
            self.known
                .extend(contact.offered().map(|offer| offer.target));
            self.spent.extend(contact.keys().spent().iter().copied());
        }
    }
}

impl<E: Env> Owner<E> {
    fn request_view(&self, address: AddressId) -> RequestReply {
        let held = self
            .model
            .address(address)
            .ok_or(ErrorCode::UnknownAddress)?;
        let loss = self.requests.loss.get(&address);
        Ok(RequestView {
            on: held.requests().is_on(),
            rows: self
                .model
                .requests_of(address)
                .map_err(|e| ErrorCode::from(&e))?
                .collect(),
            full: loss.map_or(0, |l| l.full),
            overflow: loss.map_or(0, |l| l.overflow),
            accepting: self.requests.accepting.contains_key(&address),
            may_be_accepted_on_restart: self
                .requests
                .uncertain
                .iter()
                .filter(|(id, _)| *id == address)
                .map(|(_, key)| *key)
                .collect(),
        })
    }

    // Read the actual journal once per nonempty drain (and anew for acceptance).
    // A watch notification may still be queued behind this tick.
    fn request_rotations(&self) -> Exclusions {
        let mut excluded = Exclusions::default();
        let Some(journal) = &self.changes.journal else {
            return excluded;
        };
        for rotation in journal.view() {
            for group in rotation.groups {
                for (key, state) in group.contacts {
                    match state {
                        Progress::Planned | Progress::Offered => {
                            excluded.rotating.insert(key);
                        }
                        Progress::Cut | Progress::Moved | Progress::MovedCut => {
                            excluded.local.insert((rotation.source, key));
                            if state != Progress::Cut
                                && let Some(target) = group.target
                            {
                                excluded.local.insert((target, key));
                            }
                        }
                        Progress::Cancelled | Progress::WindowClosed => {}
                    }
                }
            }
        }
        excluded
    }

    fn excluded(&self, address: AddressId, key: PeerKey, view: &Exclusions) -> bool {
        let Some(own) = self.model.address(address) else {
            return true;
        };
        self.requests.spent.contains(&key)
            || (self.changes.lost && self.requests.known.contains(&key))
            || view.rotating.contains(&key)
            || view.local.contains(&(own.key(), key))
    }

    pub(in crate::runtime::owner) fn drain_requests(&mut self) {
        let mut rotations = None;
        for address in self.lifecycle.hosts.keys().copied().collect::<Vec<_>>() {
            let batch = self.lifecycle.hosts[&address].refusals();
            self.observe_batch(address, batch, &mut rotations);
        }
    }

    pub(super) fn final_requests(&mut self, address: AddressId, batch: (Vec<(PeerKey, u64)>, u64)) {
        self.observe_batch(address, batch, &mut None);
    }

    fn observe_batch(
        &mut self,
        address: AddressId,
        (rows, overflow): (Vec<(PeerKey, u64)>, u64),
        rotations: &mut Option<Exclusions>,
    ) {
        if self.model.requests_on(address) != Ok(true) {
            return;
        }
        let loss = self.requests.loss.entry(address).or_default();
        loss.overflow = loss.overflow.saturating_add(overflow);
        for (key, first) in rows {
            if !self.can_save() || self.lags(MAX_UNSAVED - OWN_UNSAVED) {
                let loss = self.requests.loss.entry(address).or_default();
                loss.overflow = loss.overflow.saturating_add(1);
                continue;
            }
            let view = rotations.get_or_insert_with(|| self.request_rotations());
            if self.excluded(address, key, view) {
                continue;
            }
            match self.model.apply(Command::ObserveRequest {
                address,
                key,
                first,
            }) {
                Ok(changes) if !changes.is_empty() => {
                    self.append(vec![Record::RequestPut(RequestRow {
                        address,
                        key,
                        first,
                    })]);
                }
                Err(ModelError::TooManyRequests) => {
                    let loss = self.requests.loss.entry(address).or_default();
                    loss.full = loss.full.saturating_add(1);
                }
                _ => {}
            }
        }
    }

    pub(super) fn resume_request(&mut self, address: AddressId) {
        if let Some(request) = self.requests.after_drain.remove(&address) {
            self.recipient(request);
        }
    }

    pub(in crate::runtime::owner) fn recipient(
        &mut self,
        (address, action, answer): (AddressId, RequestAction, impl Into<Answer>),
    ) {
        let answer = answer.into();
        let result = if matches!(action, RequestAction::Read) {
            self.request_view(address)
        } else if !self.loaded || !self.can_save() {
            Err(ErrorCode::Internal)
        } else if self.behind() || self.requests.after_drain.contains_key(&address) {
            Err(ErrorCode::ContactBusy)
        } else if matches!(
            self.lifecycle.stage_mut(address),
            Some(super::Stage::Stopping { .. })
        ) && (matches!(action, RequestAction::Refuse(_))
            || (matches!(action, RequestAction::Switch(true))
                && self.model.requests_on(address) == Ok(false)))
        {
            // Retirement owns the observer. Recheck the edit after its final batch.
            self.requests
                .after_drain
                .insert(address, (address, action, answer));
            return;
        } else if let RequestAction::Accept(key, name) = action {
            match self.accept_request(address, key, name) {
                Err(code) => Err(code),
                Ok(revision) => {
                    // The reply waits for the save of the acceptance itself.
                    self.after_durable(revision, move |owner: &mut Self, saved| {
                        match owner.requests.accepting.get_mut(&address) {
                            Some(1) => {
                                owner.requests.accepting.remove(&address);
                            }
                            Some(count) => *count -= 1,
                            None => {}
                        }
                        if !saved {
                            // The writer could not confirm the frame. Nothing
                            // is rolled back: the contact stays in the live
                            // model, and the key may come back as an accepted
                            // contact after a restart.
                            owner.requests.uncertain.insert((address, key));
                        } else if !owner.requests.closing {
                            owner.output.contacts.insert(address);
                        }
                        let view = owner.request_view(address);
                        owner.settle(address, answer, view);
                    });
                    // A move that waited for the contact to be accepted is made now.
                    self.rotations_changed();
                    return;
                }
            }
        } else {
            self.edit_requests(address, action)
        };
        self.settle(address, answer, result);
    }

    /// Hands an inbox answer to the window or to the page.
    fn settle(&mut self, address: AddressId, answer: Answer, result: RequestReply) {
        match answer {
            Answer::Oneshot(reply) => {
                let _ = reply.send(result);
            }
            Answer::Page(ticket) => match result {
                Ok(view) => self
                    .output
                    .reply(ticket, Reply::Body(requests_body(address, view))),
                Err(code) => self.output.fail(ticket, code),
            },
        }
    }

    /// Accepts the request at once, the way a manual contact is added: the
    /// live model takes the accepted contact and drops the row in one atomic
    /// command, which [`Owner::save_accept`] saves and follows with the
    /// admission once the save is durable. No refusal holds the answer back
    /// but the model's own.
    fn accept_request(
        &mut self,
        address: AddressId,
        key: PeerKey,
        name: crate::core::DisplayName,
    ) -> Result<Revision, ErrorCode> {
        let held = self
            .model
            .address(address)
            .ok_or(ErrorCode::UnknownAddress)?;
        if held.requests().first(key).is_none() {
            return Err(ErrorCode::UnknownContact);
        }
        if self.excluded(address, key, &self.request_rotations()) {
            return Err(ErrorCode::ContactBusy);
        }
        if self.admitted(address).len() >= self.contacts.key_capacity {
            return Err(ErrorCode::LimitExceeded);
        }
        let contact = ContactId::new(self.contacts.next_contact);
        let conversation = ConversationId::new(self.contacts.next_conversation);
        if contact.get() == u64::MAX || conversation.get() == u64::MAX {
            return Err(ErrorCode::LimitExceeded);
        }
        self.model
            .apply(Command::AcceptRequest {
                address,
                key,
                name,
                contact,
                conversation,
            })
            .map_err(|e| ErrorCode::from(&e))?;
        self.contacts.next_contact = contact.get().saturating_add(1);
        self.contacts.next_conversation = conversation.get().saturating_add(1);
        let revision = self.save_accept(contact);
        *self.requests.accepting.entry(address).or_insert(0) += 1;
        Ok(revision)
    }

    /// Saves the accept of `contact` and admits it once it is saved.
    pub(in crate::runtime::owner) fn admit_once_saved(&mut self, contact: ContactId) {
        self.save_accept(contact);
        // A move that waited for the contact to be accepted is made now.
        self.rotations_changed();
    }

    /// Saves the accept of `contact`, admits it once it is saved and gives the revision of
    /// that save. The caller lets the waiting moves run after it has queued what hangs on
    /// the same revision: a move that fails to save must not count against the accept.
    pub(in crate::runtime::owner) fn save_accept(&mut self, contact: ContactId) -> Revision {
        let revision = self.commit();
        self.contacts.unsaved.insert(contact, revision);
        self.after_durable(revision, move |owner: &mut Self, saved| {
            // A block, a removal or a later accept may have taken its place.
            if saved && owner.contacts.unsaved.get(&contact) == Some(&revision) {
                owner.contacts.unsaved.remove(&contact);
                // Nothing is admitted while the runtime is closing: the saved
                // state holds the contact, and a restart admits it from there.
                if !owner.requests.closing {
                    owner.admit_contact(contact);
                }
            }
        });
        revision
    }

    fn edit_requests(&mut self, address: AddressId, action: RequestAction) -> RequestReply {
        match action {
            RequestAction::Switch(on) => {
                // Do not resurrect knocks buffered while the switch was off.
                if on
                    && self.model.requests_on(address) == Ok(false)
                    && let Some(host) = self.lifecycle.hosts.get(&address)
                {
                    let _ = host.refusals();
                }
                let changes = self
                    .model
                    .apply(Command::SetRequests { address, on })
                    .map_err(|e| ErrorCode::from(&e))?;
                if !changes.is_empty() {
                    self.append(vec![Record::RequestsSwitch(address, on)]);
                }
            }
            RequestAction::Refuse(key) => {
                // Drain duplicates received before the refusal, not after it.
                self.drain_requests();
                self.model
                    .apply(Command::RefuseRequest { address, key })
                    .map_err(|e| ErrorCode::from(&e))?;
                self.append(vec![Record::RequestRemove(address, key)]);
            }
            _ => return Err(ErrorCode::Internal),
        }
        self.request_view(address)
    }
}

/// The inbox as the page sees it.
fn requests_body(address: AddressId, view: RequestView) -> EventBody {
    EventBody::Requests(RequestsView {
        address_id: address.into(),
        on: view.on,
        rows: view
            .rows
            .iter()
            .map(|row| RequestRowView {
                key: KeyHex::new(row.key.as_bytes()),
                first_ms: row.first,
            })
            .collect(),
        full: view.full,
        overflow: view.overflow,
        accepting: view.accepting,
        may_be_accepted_on_restart: view
            .may_be_accepted_on_restart
            .iter()
            .copied()
            .map(|key| KeyHex::new(key.as_bytes()))
            .collect(),
    })
}
