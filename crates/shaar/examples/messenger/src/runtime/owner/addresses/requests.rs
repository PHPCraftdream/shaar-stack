//! Local request inbox. Only the recipient can turn a row into a contact.

use std::collections::{BTreeMap, BTreeSet};

use shaar::PeerKey;

use super::super::{Command, Env, ErrorCode, MAX_UNSAVED, Model, OWN_UNSAVED, Owner, Record};
use crate::core::contacts::{ContactId, ContactSnapshot, ConversationId, TrustState};
use crate::core::state::{AddressId, ModelError, RequestRow};
use crate::runtime::net::{Host, Progress};
use crate::runtime::{Recipient, RequestAction, RequestReply, RequestView};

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
    pub(in crate::runtime::owner) accepting: Option<AddressId>,
    pub(in crate::runtime::owner) closing: bool,
    // One edit per retiring address; reads remain available.
    after_drain: BTreeMap<AddressId, Recipient>,
    pending: Option<ContactSnapshot>,
    uncertain: Option<(AddressId, PeerKey)>,
    loss: BTreeMap<AddressId, Loss>,
    known: BTreeSet<PeerKey>,
    spent: BTreeSet<PeerKey>,
}

impl State {
    pub(in crate::runtime::owner) fn reserves(&self, key: PeerKey) -> bool {
        self.pending.as_ref().is_some_and(|c| c.current == key)
    }

    // The journal already contains this contact, even though the live model
    // does not. Carry just that delta through every later whole-model write.
    pub(in crate::runtime::owner) fn overlay(&self, snapshot: &mut crate::core::state::Snapshot) {
        let Some(contact) = &self.pending else {
            return;
        };
        snapshot
            .requests
            .retain(|row| row.address != contact.address || row.key != contact.current);
        let at = snapshot.contacts.partition_point(|c| c.id < contact.id);
        snapshot.contacts.insert(at, contact.clone());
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
            accepting: self.requests.accepting == Some(address),
            may_be_accepted_on_restart: self
                .requests
                .uncertain
                .and_then(|(id, key)| (id == address).then_some(key)),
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

    pub(in crate::runtime::owner) fn recipient(&mut self, (address, action, reply): Recipient) {
        let result = if matches!(action, RequestAction::Read) {
            self.request_view(address)
        } else if !self.loaded || !self.can_save() {
            Err(ErrorCode::Internal)
        } else if self.requests.accepting.is_some()
            || self.behind()
            || self.requests.after_drain.contains_key(&address)
        {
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
                .insert(address, (address, action, reply));
            return;
        } else if let RequestAction::Accept(key, name) = action {
            match self.stage(address, key, name) {
                Err(code) => Err(code),
                Ok(pending) => {
                    let contact = pending.id;
                    self.contacts.next_contact = contact.get().saturating_add(1);
                    self.contacts.next_conversation = pending.conversation.get().saturating_add(1);
                    self.requests.accepting = Some(address);
                    self.requests.pending = Some(pending.clone());
                    let revision = self.commit();
                    self.after_durable(revision, move |owner, saved| {
                        owner.requests.accepting = None;
                        owner.requests.pending = None;
                        if !saved || Self::publish(&mut owner.model, &pending).is_err() {
                            owner.requests.uncertain = Some((address, key));
                        } else {
                            owner.requests.index(&owner.model);
                            owner.contacts.load(&owner.model);
                            if !owner.requests.closing {
                                owner.output.contacts.insert(address);
                                owner.admit_contact(contact);
                            }
                        }
                        if !owner.requests.closing {
                            owner.rotations_changed();
                        }
                        let _ = reply.send(owner.request_view(address));
                    });
                    return;
                }
            }
        } else {
            self.edit_requests(address, action)
        };
        let _ = reply.send(result);
    }

    fn stage(
        &self,
        address: AddressId,
        key: PeerKey,
        name: crate::core::DisplayName,
    ) -> Result<ContactSnapshot, ErrorCode> {
        if !self.gate.is_empty() {
            return Err(ErrorCode::ContactBusy);
        }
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
        let mut staged = self.model.clone();
        let contact = ContactId::new(self.contacts.next_contact);
        let conversation = ConversationId::new(self.contacts.next_conversation);
        if contact.get() == u64::MAX || conversation.get() == u64::MAX {
            return Err(ErrorCode::LimitExceeded);
        }
        Self::apply_accept(&mut staged, address, key, name, contact, conversation)?;
        Ok(staged
            .contact(contact)
            .ok_or(ErrorCode::Internal)?
            .snapshot())
    }

    fn publish(model: &mut Model, pending: &ContactSnapshot) -> Result<(), ErrorCode> {
        Self::apply_accept(
            model,
            pending.address,
            pending.current,
            pending.name.clone(),
            pending.id,
            pending.conversation,
        )
    }

    fn apply_accept(
        model: &mut Model,
        address: AddressId,
        key: PeerKey,
        name: crate::core::DisplayName,
        contact: ContactId,
        conversation: ConversationId,
    ) -> Result<(), ErrorCode> {
        model
            .apply(Command::AcceptRequest {
                address,
                key,
                name,
                contact,
                conversation,
            })
            .map_err(|e| ErrorCode::from(&e))?;
        model
            .apply(Command::SetTrust {
                contact,
                trust: TrustState::Accepted,
            })
            .map_err(|e| ErrorCode::from(&e))?;
        Ok(())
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
