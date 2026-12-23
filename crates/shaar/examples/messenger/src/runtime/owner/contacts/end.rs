//! The page's commands that end part of a key change: an offer withdrawn, a contact removed
//! from the old address, and one let back.
//!
//! A cut is a mark in the model first: the hosts follow it at once, and the journal is asked
//! only when it is saved. A contact that has not moved is let back by lifting the mark. While
//! the journal records the cut, its attach leaves the key out of every start, so the owner
//! allows it again on each host that comes up. Once the lift is saved, the rotation is dropped
//! when nothing else in it is worth remembering, else the journal lifts the cut alone.

use shaar::{PeerKey, RotatorError};

use super::super::output::{Reply, Ticket};
use super::super::{Env, Owner};
use crate::bridge::{self, ErrorCode};
use crate::core::contacts::ContactId;
use crate::core::rotation::Progress;
use crate::core::state::{AddressId, Command};
use crate::runtime::net::RotationId;

/// The rotation the page names: 32 hexadecimal digits.
fn rotation_of(id: &bridge::RotationId) -> Option<RotationId> {
    let text = id.as_str().as_bytes();
    if text.len() != 32 {
        return None;
    }
    let mut out = [0; 16];
    for (byte, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// One contact of a rotation that a command names.
struct Member {
    contact: ContactId,
    /// The address the rotation moves it away from.
    source: AddressId,
    /// Its entries, each with where it stands.
    entries: Vec<(PeerKey, Progress)>,
}

impl<E: Env> Owner<E> {
    fn member(
        &self,
        rotation: RotationId,
        contact: &bridge::ContactId,
    ) -> Result<Member, ErrorCode> {
        let found = self
            .changes
            .find(rotation)
            .ok_or(ErrorCode::RotationRefused)?;
        let source = self
            .model
            .addresses()
            .find(|address| address.key() == found.source)
            .ok_or(ErrorCode::UnknownAddress)?
            .id();
        let contact = ContactId::try_from(contact)?;
        let record = self
            .model
            .contact(contact)
            .ok_or(ErrorCode::UnknownContact)?;
        let entries: Vec<(PeerKey, Progress)> = found
            .groups
            .iter()
            .flat_map(|group| &group.contacts)
            .filter(|(key, _)| record.keys().contains(*key))
            .copied()
            .collect();
        if entries.is_empty() {
            return Err(ErrorCode::UnknownContact);
        }
        Ok(Member {
            contact,
            source,
            entries,
        })
    }

    /// The journal and the rotation of a command; never refused for a slow store.
    fn named_rotation(&self, id: &bridge::RotationId) -> Result<RotationId, ErrorCode> {
        if !self.changes.open() {
            return Err(self.changes.refusal());
        }
        rotation_of(id).ok_or(ErrorCode::RotationRefused)
    }

    /// Withdraws the offers that are open; a contact that has moved stays moved.
    pub(in crate::runtime::owner) fn cancel_rotation(
        &mut self,
        ticket: Ticket,
        rotation: &bridge::RotationId,
        contacts: &[bridge::ContactId],
    ) {
        let found = self.named_rotation(rotation).and_then(|id| {
            let members = contacts.iter().map(|contact| self.member(id, contact));
            Ok((id, members.collect::<Result<Vec<_>, _>>()?))
        });
        let (id, members) = match found {
            Ok(found) => found,
            Err(code) => return self.output.fail(ticket, code),
        };
        let open: Vec<PeerKey> = members
            .iter()
            .flat_map(|member| &member.entries)
            .filter(|(_, progress)| matches!(progress, Progress::Planned | Progress::Offered))
            .map(|&(key, _)| key)
            .collect();
        let Some(journal) = self.changes.journal.clone().filter(|_| !open.is_empty()) else {
            return self.output.reply(ticket, Reply::Rotations);
        };
        self.spawn_or(
            async move { journal.cancel(id, &open).await.map(drop) },
            || Err(RotatorError::Closed),
            move |owner: &mut Self, done| owner.change_ended(ticket, done),
        );
    }

    /// Removes a contact from the old address: it is shut out now, and the journal is asked
    /// once the mark is saved.
    pub(in crate::runtime::owner) fn retire_contact(
        &mut self,
        ticket: Ticket,
        rotation: &bridge::RotationId,
        contact: &bridge::ContactId,
    ) {
        let found = self
            .named_rotation(rotation)
            .and_then(|id| Ok((id, self.member(id, contact)?)));
        let (id, member) = match found {
            Ok(found) => found,
            Err(code) => return self.output.fail(ticket, code),
        };
        let address = member.source;
        let mut changed = false;
        for &(key, _) in &member.entries {
            match self.model.apply(Command::CutKey { address, key }) {
                Ok(changes) => changed |= !changes.is_empty(),
                Err(error) => return self.output.fail(ticket, (&error).into()),
            }
        }
        let here = self.model.contact(member.contact);
        if here.is_some_and(|found| found.address() == address) {
            self.hush_talk(member.contact);
        }
        if changed {
            self.commit();
            self.output.contacts.insert(address);
        }
        self.output.rotations = true;
        self.rotations_changed();
        let ticket = self.output.park(ticket);
        self.after_durable(self.revision, move |owner: &mut Self, saved| {
            let journal = owner.changes.journal.clone().filter(|_| saved);
            let Some(journal) = journal else {
                return owner.output.fail(ticket, ErrorCode::Internal);
            };
            // One let back meanwhile is not cut.
            let cut: Vec<PeerKey> = member
                .entries
                .iter()
                .map(|&(key, _)| key)
                .filter(|&key| owner.model.is_cut(address, key))
                .collect();
            if cut.is_empty() {
                return owner.change_ended(ticket, Ok(()));
            }
            let asked = cut.clone();
            owner.spawn_or(
                async move {
                    for key in asked {
                        match journal.cut(id, key).await {
                            // Never offered: there is nothing to cut, only to withdraw.
                            Err(RotatorError::NotOffered) => {
                                journal.cancel(id, &[key]).await?;
                            }
                            done => done?,
                        }
                    }
                    Ok::<(), RotatorError>(())
                },
                || Err(RotatorError::Closed),
                move |owner: &mut Self, done| {
                    // Or let back while the call ran.
                    owner.after_cuts(address, &cut);
                    owner.change_ended(ticket, done);
                },
            );
        });
    }

    /// Lifts the cut of a contact on the address it was removed from.
    pub(in crate::runtime::owner) fn let_back(
        &mut self,
        ticket: Ticket,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) {
        match self.lifted(address, contact) {
            Ok(contact) => {
                self.output.rotations = true;
                // The hosts are given the key again once the lift is saved.
                self.rotations_changed();
                let ticket = self.output.park(ticket);
                self.after_durable(self.revision, move |owner: &mut Self, saved| {
                    if !saved {
                        return owner.output.fail(ticket, ErrorCode::Internal);
                    }
                    owner.wake_talk(contact);
                    owner.output.reply(ticket, Reply::Rotations);
                });
            }
            Err(code) => self.output.fail(ticket, code),
        }
    }

    fn lifted(
        &mut self,
        address: &bridge::AddressId,
        contact: &bridge::ContactId,
    ) -> Result<ContactId, ErrorCode> {
        if !self.changes.open() {
            return Err(self.changes.refusal());
        }
        self.savable()?;
        let address = AddressId::try_from(address)?;
        if self.model.address(address).is_none() {
            return Err(ErrorCode::UnknownAddress);
        }
        let contact = ContactId::try_from(contact)?;
        let record = self
            .model
            .contact(contact)
            .ok_or(ErrorCode::UnknownContact)?;
        // The journal holds no move for a key that was cut after it: nothing would be given
        // back to a contact that has moved.
        let source = self.model.address(address).map(|found| found.key());
        let keys = record.keys().keys();
        if source.is_some_and(|source| keys.iter().any(|&key| self.changes.moved_from(source, key)))
        {
            return Err(ErrorCode::ContactHasMoved);
        }
        let cut: Vec<PeerKey> = record
            .keys()
            .keys()
            .iter()
            .copied()
            .filter(|&key| self.model.is_cut(address, key))
            .collect();
        let mut changed = false;
        for key in cut {
            let lift = Command::LetBack { address, key };
            let changes = self
                .model
                .apply(lift)
                .map_err(|error| ErrorCode::from(&error))?;
            changed |= !changes.is_empty();
        }
        if changed {
            self.commit();
            self.output.contacts.insert(address);
        }
        Ok(contact)
    }

    /// Answers a command once the journal has recorded it.
    fn change_ended(&mut self, ticket: Ticket, done: Result<(), RotatorError>) {
        self.rotations_changed();
        match done {
            // Forgotten meanwhile: nothing of it is left to end.
            Ok(()) | Err(RotatorError::UnknownRotation) => {
                self.output.reply(ticket, Reply::Rotations);
            }
            Err(error) => self.output.fail(ticket, (&error).into()),
        }
    }
}
