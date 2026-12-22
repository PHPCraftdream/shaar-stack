//! The page's commands on a key change: the preview, which changes nothing, and the start.
//!
//! A start makes a key for each group, has the journal record the plan under those keys,
//! then saves the new addresses and the redirects in one revision and starts the hosts. A
//! crash between the steps leaves unused key files, or a rotation that the next run cancels,
//! or addresses that the next run starts and advances.

use std::sync::Arc;

use shaar::identity::Identity;
use shaar::{
    PeerKey, RotationBounds, RotationPlan, RotationRequest, RotationTarget, RotatorError,
    ServingState, plan_rotation,
};

use super::super::addresses::MAX_LIVE_ADDRESSES;
use super::super::output::{Reply, Ticket};
use super::super::{Env, Owner};
use super::rotation::WINDOW;
use crate::bridge::{
    self, ErrorCode, EventBody, Grouping, RotationGroupView, RotationPreviewView,
    RotationTargetCode, RotationWarning,
};
use crate::core::contacts::{ContactId, ContactPhase, KeyLabel, TrustState};
use crate::core::rotation::has_room;
use crate::core::state::{AddressId, Command, MAX_ADDRESSES, Model, RunState};
use crate::runtime::data::{KeyStore, StoreError};
use crate::runtime::errors::preview;

/// What the user asked to start.
struct Choice {
    source: AddressId,
    chosen: Vec<ContactId>,
    grouping: Grouping,
    /// New keys it takes.
    groups: usize,
}

/// The keys of one start, in the order of its groups.
type Made = Vec<(KeyLabel, Identity)>;

/// How many groups a choice of `chosen` contacts makes.
fn group_count(grouping: &Grouping, chosen: usize) -> usize {
    match grouping {
        Grouping::OneNewKey => 1,
        Grouping::PerContact => chosen,
        Grouping::Partition(groups) => groups.len(),
    }
}

fn chosen_ids(chosen: &[bridge::ContactId]) -> Result<Vec<ContactId>, ErrorCode> {
    chosen.iter().map(ContactId::try_from).collect()
}

/// `count` new keys; on a failure none is left behind.
async fn create_keys<K: KeyStore>(keys: &K, count: usize) -> Result<Made, StoreError> {
    let mut made = Vec::with_capacity(count);
    for _ in 0..count {
        match keys.create().await {
            Ok(key) => made.push(key),
            Err(error) => {
                for (label, _) in &made {
                    // The failure of the creation is the one reported.
                    let _ = keys.delete(label).await;
                }
                return Err(error);
            }
        }
    }
    Ok(made)
}

impl<E: Env> Owner<E> {
    /// Plans with the SDK's planner and changes nothing.
    pub(in crate::runtime::owner) fn preview_rotation(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        chosen: Vec<bridge::ContactId>,
        grouping: Grouping,
    ) {
        if let Some(contact) = self.kept_out(address, &chosen) {
            return self
                .output
                .refuse_contact(ticket, ErrorCode::ContactKeptOut, contact);
        }
        match self.previewed(address, &chosen, &grouping) {
            Ok(view) => {
                let body = EventBody::RotationPreview(view);
                self.output.reply(ticket, Reply::Body(body));
            }
            Err(code) => self.output.fail(ticket, code),
        }
    }

    /// Makes the keys first; everything else follows when they are there.
    pub(in crate::runtime::owner) fn start_rotation(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        chosen: Vec<bridge::ContactId>,
        grouping: Grouping,
    ) {
        if let Some(contact) = self.kept_out(address, &chosen) {
            return self
                .output
                .refuse_contact(ticket, ErrorCode::ContactKeptOut, contact);
        }
        let choice = match self.checked(address, &chosen, grouping) {
            Ok(choice) => choice,
            Err(code) => return self.output.fail(ticket, code),
        };
        let groups = choice.groups;
        self.changes.start = Some(Vec::new());
        // They count against the addresses there may be until they are addresses, and
        // their places among the running ones are kept for them.
        self.lifecycle.creating += groups;
        self.lifecycle.reserved += groups;
        let keys = Arc::clone(&self.keys);
        self.spawn_or(
            async move { create_keys(keys.as_ref(), groups).await },
            || Err(StoreError::Failed),
            move |owner: &mut Self, made| owner.keys_made(ticket, choice, made),
        );
    }

    /// A chosen contact whose key is cut from the address, by the model's mark or still by
    /// the journal's record: it begins no change with it, also after a let back until the
    /// journal has lifted or dropped the cut. A choice that does not name the address and its
    /// contacts is left to the other checks.
    fn kept_out(
        &self,
        address: &bridge::AddressId,
        chosen: &[bridge::ContactId],
    ) -> Option<ContactId> {
        let address = AddressId::try_from(address).ok()?;
        let cut = self
            .changes
            .recorded_cuts(self.model.address(address)?.key());
        chosen
            .iter()
            .filter_map(|id| ContactId::try_from(id).ok())
            .find(|&id| {
                self.model.contact(id).is_some_and(|found| {
                    let key = found.keys().current();
                    found.address() == address
                        && (self.model.is_cut(address, key) || cut.contains(&key))
                })
            })
    }

    fn previewed(
        &self,
        address: &bridge::AddressId,
        chosen: &[bridge::ContactId],
        grouping: &Grouping,
    ) -> Result<RotationPreviewView, ErrorCode> {
        let address = AddressId::try_from(address)?;
        let ids = chosen_ids(chosen)?;
        let targets = vec![RotationTarget::Fresh; group_count(grouping, ids.len())];
        let (held, plan) = self.planned(address, &ids, grouping, &targets)?;
        let groups: Vec<RotationGroupView> = plan
            .groups()
            .iter()
            .map(|group| RotationGroupView {
                target: RotationTargetCode::Fresh,
                contacts: group
                    .contacts()
                    .iter()
                    .filter_map(|key| {
                        let at = held.iter().position(|held| held == key)?;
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

    /// The current keys of the chosen contacts and the plan for them.
    fn planned(
        &self,
        address: AddressId,
        chosen: &[ContactId],
        grouping: &Grouping,
        targets: &[RotationTarget],
    ) -> Result<(Vec<PeerKey>, RotationPlan), ErrorCode> {
        let Some(source) = self.model.address(address) else {
            return Err(ErrorCode::UnknownAddress);
        };
        let input = self
            .model
            .rotation_input(address, chosen)
            .map_err(|error| preview(&error))?;
        let grouping = match grouping {
            Grouping::OneNewKey => shaar::Grouping::OneNewKey,
            Grouping::PerContact => shaar::Grouping::PerContact,
            Grouping::Partition(groups) => {
                let groups = groups
                    .iter()
                    .map(|group| self.current_keys(address, group))
                    .collect::<Result<Vec<_>, _>>()?;
                shaar::Grouping::Partition(groups)
            }
        };
        let request = RotationRequest {
            source: source.key(),
            contacts: input.contacts(),
            chosen: input.chosen(),
            grouping,
            targets,
            bounds: RotationBounds::DEFAULT,
        };
        let plan = plan_rotation(&request).map_err(|error| ErrorCode::from(&error))?;
        Ok((input.chosen().to_vec(), plan))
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

    /// The plan that offers a redirecting contact the same target under the key it has
    /// now.
    pub(super) fn reoffer_plan(&self, contact: ContactId, target: PeerKey) -> Option<RotationPlan> {
        let input = self.model.reoffer_input(contact).ok()?;
        let address = self.model.contact(contact)?.address();
        let request = RotationRequest {
            source: self.model.address(address)?.key(),
            contacts: input.contacts(),
            chosen: input.chosen(),
            grouping: shaar::Grouping::OneNewKey,
            targets: &[RotationTarget::Key(target)],
            bounds: RotationBounds::DEFAULT,
        };
        plan_rotation(&request).ok()
    }

    /// Everything a start needs, before a key is made for it.
    fn checked(
        &self,
        address: &bridge::AddressId,
        chosen: &[bridge::ContactId],
        grouping: Grouping,
    ) -> Result<Choice, ErrorCode> {
        if !self.changes.open() {
            return Err(self.changes.refusal());
        }
        self.savable()?;
        if self.changes.start.is_some() {
            return Err(ErrorCode::AddressBusy);
        }
        let source = AddressId::try_from(address)?;
        let chosen = chosen_ids(chosen)?;
        let mut choice = Choice {
            source,
            groups: group_count(&grouping, chosen.len()),
            chosen,
            grouping,
        };
        let targets = vec![RotationTarget::Fresh; choice.groups];
        let plan = self.startable(&choice, &targets, self.lifecycle.creating)?;
        choice.groups = plan.groups().len();
        Ok(choice)
    }

    /// The plan of `choice` if it may start now; `creating` counts the keys that others
    /// are making for new addresses.
    fn startable(
        &self,
        choice: &Choice,
        targets: &[RotationTarget],
        creating: usize,
    ) -> Result<RotationPlan, ErrorCode> {
        let found = self.model.address(choice.source);
        if found.is_some_and(|found| found.serving() != ServingState::Serving) {
            return Err(ErrorCode::AddressBusy);
        }
        let (held, plan) =
            self.planned(choice.source, &choice.chosen, &choice.grouping, targets)?;
        if held
            .iter()
            .any(|&key| self.model.is_cut(choice.source, key))
        {
            return Err(ErrorCode::RotationRefused);
        }
        let groups = plan.groups().len();
        let all = self.model.addresses().count() + creating + groups;
        if !has_room(
            &self.model,
            self.lifecycle.live_count(),
            MAX_LIVE_ADDRESSES,
            groups,
        ) || all > MAX_ADDRESSES
        {
            return Err(ErrorCode::TooManyRunning);
        }
        Ok(plan)
    }

    fn keys_made(&mut self, ticket: Ticket, choice: Choice, made: Result<Made, StoreError>) {
        let made = match made {
            Ok(made) => made,
            Err(error) => return self.abandon(ticket, choice.groups, Vec::new(), (&error).into()),
        };
        let targets: Vec<PeerKey> = made
            .iter()
            .map(|(_, identity)| PeerKey::of(identity))
            .collect();
        let named: Vec<RotationTarget> = targets.iter().copied().map(RotationTarget::Key).collect();
        // Looked at again: the contacts and the room may have changed meanwhile.
        let others = self.lifecycle.creating.saturating_sub(choice.groups);
        let plan = match self.startable(&choice, &named, others) {
            Ok(plan) => plan,
            Err(code) => return self.abandon(ticket, choice.groups, made, code),
        };
        self.changes.start = Some(targets);
        // Every accept of the chosen is saved first.
        self.after_durable(self.revision, move |owner: &mut Self, saved| {
            if !saved {
                return owner.abandon(ticket, choice.groups, made, ErrorCode::Internal);
            }
            owner.begin_rotation(ticket, choice, made, plan);
        });
    }

    fn begin_rotation(&mut self, ticket: Ticket, choice: Choice, made: Made, plan: RotationPlan) {
        let Some(journal) = self.changes.journal.clone() else {
            return self.abandon(ticket, choice.groups, made, ErrorCode::Internal);
        };
        self.spawn_or(
            async move { journal.begin(plan, WINDOW).await },
            || Err(RotatorError::Closed),
            move |owner: &mut Self, begun| match begun {
                Ok(_) => owner.rotation_begun(ticket, choice, made),
                Err(error) => owner.abandon(ticket, choice.groups, made, (&error).into()),
            },
        );
    }

    fn rotation_begun(&mut self, ticket: Ticket, choice: Choice, made: Made) {
        self.read_rotations();
        let new = match self.adopt(&choice, &made) {
            Ok(new) => new,
            Err(code) => return self.abandon(ticket, choice.groups, made, code),
        };
        self.end_start(choice.groups);
        self.output.reply(ticket, Reply::Rotations);
        // At shutdown they are saved and start with the next run.
        if !self.changes.stopped {
            for address in new {
                self.launch(address);
            }
        }
        self.reconcile_keys();
    }

    /// Saves the new addresses and the redirects in one revision, or nothing.
    fn adopt(&mut self, choice: &Choice, made: &Made) -> Result<Vec<AddressId>, ErrorCode> {
        let Some(source) = self.model.address(choice.source) else {
            return Err(ErrorCode::UnknownAddress);
        };
        let label = source.label().clone();
        let mut model: Model = self.model.clone();
        // Saved with the new addresses, before anything can be offered: a journal that is
        // gone later is then missed, and one without this flag holds only an orphan.
        model
            .apply(Command::ExpectRotations)
            .map_err(|error| ErrorCode::from(&error))?;
        let mut new = Vec::with_capacity(made.len());
        for (at, (key_label, identity)) in (0..).zip(made) {
            let id = AddressId::new(self.lifecycle.next_id.saturating_add(at));
            let add = Command::AddAddress {
                id,
                label: label.clone(),
                key: PeerKey::of(identity),
                key_label: key_label.clone(),
            };
            let wanted = RunState::Running;
            model
                .apply(add)
                .and_then(|_| {
                    model.apply(Command::SetWanted {
                        address: id,
                        wanted,
                    })
                })
                .map_err(|error| ErrorCode::from(&error))?;
            new.push(id);
        }
        for &contact in &choice.chosen {
            let moving = model.contact(contact).is_some_and(|found| {
                found.address() == choice.source
                    && found.trust() == TrustState::Accepted
                    && found.phase() == ContactPhase::Active
            });
            // One blocked or removed meanwhile is cancelled by the next look.
            if moving {
                model
                    .apply(Command::BeginRedirect { contact })
                    .map_err(|error| ErrorCode::from(&error))?;
            }
        }
        self.model = model;
        self.lifecycle.next_id = self.lifecycle.next_id.saturating_add(made.len() as u64);
        self.commit();
        let keys = new.iter().zip(made);
        self.qr.send_modify(|qr| {
            qr.extend(keys.map(|(&id, (_, identity))| (id, PeerKey::of(identity))));
        });
        self.output.addresses = true;
        self.output.contacts.insert(choice.source);
        self.output.contacts.extend(new.iter().copied());
        Ok(new)
    }

    fn end_start(&mut self, groups: usize) {
        self.changes.start = None;
        self.lifecycle.creating = self.lifecycle.creating.saturating_sub(groups);
        self.lifecycle.reserved = self.lifecycle.reserved.saturating_sub(groups);
    }

    /// A start that goes no further: its keys are deleted, and a rotation recorded for them
    /// is cancelled by the next look.
    fn abandon(&mut self, ticket: Ticket, groups: usize, made: Made, code: ErrorCode) {
        self.end_start(groups);
        for (label, _) in made {
            self.delete_key(label);
        }
        self.output.fail(ticket, code);
        self.rotations_changed();
    }
}
