//! The writer's copy of what is saved: the difference of a model from it, the application of
//! a change to it and its cutting into parts.

use std::collections::BTreeMap;
use std::mem;

use shaar::PeerKey;
use zeroize::Zeroizing;

use super::codec::{self, Block, Counts, Op, Wiped};
use super::{CodecError, FRAME_BYTES, MAX_FRAME_CHANGES, MAX_PARTS, MAX_REMOVED_KEYS};
use crate::core::Language;
use crate::core::contacts::{
    ContactId, ContactSnapshot, ConversationId, KeyLabel, MAX_CONTACTS_PER_ADDRESS,
    MAX_KEYS_PER_CONTACT,
};
use crate::core::state::{
    AddressId, AddressSnapshot, CutMark, MAX_ADDRESSES, MAX_CUT_MARKS, Snapshot,
};
use crate::runtime::data::{History, Record, Saved};

/// Most contacts of a saved model.
const MAX_CONTACTS: usize = MAX_ADDRESSES * MAX_CONTACTS_PER_ADDRESS;

/// One change to the saved state.
pub(super) enum Change {
    KeyLimit {
        version: u16,
        limit: usize,
    },
    AddressPut(AddressSnapshot),
    AddressRemove(AddressId),
    ContactPut(ContactSnapshot),
    ContactRemove(ContactId),
    CutPut(CutMark),
    CutRemove(AddressId, PeerKey),
    /// Whether a rotation journal is expected.
    RotationsExpected(bool),
    /// Whether started addresses ask the home router to open a port.
    RouterMapping(bool),
    /// The language the user chose; `None` leaves it to the page.
    Language(Option<Language>),
    RemovedKey(KeyLabel),
    /// Any record but a model.
    History(Record),
}

impl Change {
    /// Whether it removes an address, a contact, a cut mark, a conversation or a key label.
    pub(super) fn removes(&self) -> bool {
        matches!(
            self,
            Self::AddressRemove(_)
                | Self::ContactRemove(_)
                | Self::CutRemove(..)
                | Self::RemovedKey(_)
                | Self::History(Record::Dropped(_))
        )
    }

    /// Whether a part of a snapshot may carry the change: it only adds.
    pub(super) fn builds(&self) -> bool {
        matches!(
            self,
            Self::KeyLimit { .. }
                | Self::AddressPut(_)
                | Self::ContactPut(_)
                | Self::CutPut(_)
                | Self::RotationsExpected(_)
                | Self::RouterMapping(_)
                | Self::Language(_)
                | Self::RemovedKey(_)
                | Self::History(Record::Appended(..))
        )
    }
}

/// The changes of one append, encoded. They go into one batch together.
#[derive(Default)]
pub struct Changes {
    text: Wiped,
    count: usize,
    removes: bool,
}

impl Changes {
    /// Whether the append changed nothing.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether it removed an address, a contact, a cut mark, a conversation or a key label.
    pub fn removes(&self) -> bool {
        self.removes
    }

    pub(super) fn text(&self) -> &[u8] {
        self.text.bytes()
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }

    fn add(&mut self, change: &Change) -> Result<(), CodecError> {
        if self.count > 0 {
            self.text.extend(b",");
        }
        codec::encode(&Op::from(change), &mut self.text)?;
        self.count += 1;
        self.removes |= change.removes();
        if self.count > MAX_FRAME_CHANGES
            || self.text.bytes().len() > FRAME_BYTES - Block::BATCH_OVERHEAD
        {
            return Err(CodecError::TooLarge);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Model {
    version: u16,
    key_limit: usize,
    addresses: BTreeMap<AddressId, AddressSnapshot>,
    contacts: BTreeMap<ContactId, ContactSnapshot>,
    cuts: BTreeMap<(PeerKey, AddressId), CutMark>,
    rotations_expected: bool,
    router_mapping: bool,
    language: Option<Language>,
}

impl Model {
    fn names(&self, label: &KeyLabel) -> bool {
        self.addresses
            .values()
            .any(|address| address.key_label == *label)
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            version: self.version,
            key_limit: self.key_limit,
            addresses: self.addresses.values().cloned().collect(),
            contacts: self.contacts.values().cloned().collect(),
            cuts: self.cuts.values().copied().collect(),
            rotations_expected: self.rotations_expected,
            router_mapping: self.router_mapping,
            language: self.language,
        }
    }
}

/// The writer's copy of the saved state, and the key labels of removed addresses whose files
/// may still exist. After an error of [`Mirror::append`] it is half-changed and the journal
/// is lost.
#[derive(Default)]
pub struct Mirror {
    model: Option<Model>,
    history: History,
    /// Ascending by text.
    removed_keys: Vec<KeyLabel>,
    /// Forgotten but still in the snapshot a reader has: they count against the bound until
    /// the next one. Ascending by text.
    forgotten: Vec<KeyLabel>,
}

impl Mirror {
    /// The saved state.
    pub fn saved(&self) -> Saved {
        Saved {
            model: self.model.as_ref().map(Model::snapshot),
            history: self.history.clone(),
        }
    }

    /// The key labels of removed addresses.
    pub fn removed_keys(&self) -> &[KeyLabel] {
        &self.removed_keys
    }

    /// Forgets the labels `keep` refuses, once their files are gone. It takes effect on disk
    /// with the next snapshot.
    pub fn retain_removed_keys(&mut self, mut keep: impl FnMut(&KeyLabel) -> bool) {
        let gone = self.removed_keys.extract_if(.., |label| !keep(label));
        self.forgotten.extend(gone);
        self.forgotten
            .sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
    }

    /// Applies the records of one append and returns what to write for them.
    pub fn append(&mut self, records: Vec<Record>) -> Result<Changes, CodecError> {
        let mut changes = Changes::default();
        for record in records {
            match record {
                Record::Model(snapshot) => {
                    for change in self.difference(snapshot)? {
                        self.take(change, &mut changes)?;
                    }
                }
                // [`Mirror::import`] takes it: it has no batch.
                Record::Import(_) => return Err(CodecError::Order),
                record => self.take(Change::History(record), &mut changes)?,
            }
        }
        Ok(changes)
    }

    /// Applies the model of an import without encoding it, so that no frame bounds it; only
    /// a snapshot then saves it. One that would remove anything is refused.
    pub fn import(&mut self, snapshot: Snapshot) -> Result<(), CodecError> {
        for change in self.difference(snapshot)? {
            if change.removes() {
                return Err(CodecError::Refused);
            }
            self.apply(change)?;
        }
        Ok(())
    }

    fn take(&mut self, change: Change, changes: &mut Changes) -> Result<(), CodecError> {
        changes.add(&change)?;
        self.apply(change)
    }

    /// The changes from the saved model to `new`, removals first and removed keys last.
    fn difference(&self, new: Snapshot) -> Result<Vec<Change>, CodecError> {
        if new.addresses.len() > MAX_ADDRESSES
            || new.contacts.len() > MAX_CONTACTS
            || new.cuts.len() > MAX_CUT_MARKS
            || new.key_limit > MAX_KEYS_PER_CONTACT
            || new
                .contacts
                .iter()
                .any(|contact| contact.keys.len() > MAX_KEYS_PER_CONTACT)
        {
            return Err(CodecError::TooLarge);
        }
        // The merge walk needs both sides ascending by id.
        if !new.addresses.is_sorted_by(|a, b| a.id < b.id)
            || !new.contacts.is_sorted_by(|a, b| a.id < b.id)
            || !new.cuts.is_sorted_by(|a, b| cut_place(a) < cut_place(b))
        {
            return Err(CodecError::Refused);
        }
        let old = self.model.as_ref();
        let removed_keys: Vec<KeyLabel> = old
            .into_iter()
            .flat_map(|model| model.addresses.values())
            .map(|address| &address.key_label)
            .filter(|label| !new.addresses.iter().any(|a| a.key_label == **label))
            .cloned()
            .collect();
        let mut changes = Vec::new();
        if old.is_none_or(|m| m.version != new.version || m.key_limit != new.key_limit) {
            changes.push(Change::KeyLimit {
                version: new.version,
                limit: new.key_limit,
            });
        }
        let (gone_addresses, addresses) = merge(old.map(|m| &m.addresses), new.addresses, |a| a.id);
        let (gone_contacts, contacts) = merge(old.map(|m| &m.contacts), new.contacts, |c| c.id);
        let (gone_cuts, cuts) = merge(old.map(|m| &m.cuts), new.cuts, cut_place);
        changes.extend(gone_addresses.into_iter().map(Change::AddressRemove));
        changes.extend(gone_contacts.into_iter().map(Change::ContactRemove));
        let gone_cuts = gone_cuts.into_iter();
        changes.extend(gone_cuts.map(|(key, address)| Change::CutRemove(address, key)));
        changes.extend(addresses.into_iter().map(Change::AddressPut));
        changes.extend(contacts.into_iter().map(Change::ContactPut));
        changes.extend(cuts.into_iter().map(Change::CutPut));
        if old.is_some_and(|m| m.rotations_expected) != new.rotations_expected {
            changes.push(Change::RotationsExpected(new.rotations_expected));
        }
        if old.is_some_and(|m| m.router_mapping) != new.router_mapping {
            changes.push(Change::RouterMapping(new.router_mapping));
        }
        if old.and_then(|m| m.language) != new.language {
            changes.push(Change::Language(new.language));
        }
        changes.extend(removed_keys.into_iter().map(Change::RemovedKey));
        Ok(changes)
    }

    pub(super) fn apply(&mut self, change: Change) -> Result<(), CodecError> {
        match change {
            Change::KeyLimit { version, limit } => {
                let model = self.model.get_or_insert_default();
                model.version = version;
                model.key_limit = limit;
            }
            Change::AddressPut(address) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                if model.addresses.len() >= MAX_ADDRESSES
                    && !model.addresses.contains_key(&address.id)
                {
                    return Err(CodecError::TooLarge);
                }
                // A label in use again: its file must not be deleted.
                take_out(&mut self.removed_keys, &address.key_label);
                take_out(&mut self.forgotten, &address.key_label);
                model.addresses.insert(address.id, address);
            }
            Change::AddressRemove(id) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                model.addresses.remove(&id).ok_or(CodecError::Refused)?;
            }
            Change::ContactPut(contact) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                if model.contacts.len() >= MAX_CONTACTS && !model.contacts.contains_key(&contact.id)
                {
                    return Err(CodecError::TooLarge);
                }
                model.contacts.insert(contact.id, contact);
            }
            Change::ContactRemove(id) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                model.contacts.remove(&id).ok_or(CodecError::Refused)?;
            }
            Change::CutPut(mark) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                let place = cut_place(&mark);
                if model.cuts.len() >= MAX_CUT_MARKS && !model.cuts.contains_key(&place) {
                    return Err(CodecError::TooLarge);
                }
                model.cuts.insert(place, mark);
            }
            Change::CutRemove(address, key) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                model
                    .cuts
                    .remove(&(key, address))
                    .ok_or(CodecError::Refused)?;
            }
            Change::RotationsExpected(expected) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                model.rotations_expected = expected;
            }
            Change::RouterMapping(on) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                model.router_mapping = on;
            }
            Change::Language(language) => {
                let model = self.model.as_mut().ok_or(CodecError::Refused)?;
                model.language = language;
            }
            Change::RemovedKey(label) => {
                if self.model.as_ref().is_some_and(|model| model.names(&label)) {
                    return Err(CodecError::Refused);
                }
                take_out(&mut self.forgotten, &label);
                if let Err(at) = find(&self.removed_keys, &label) {
                    if self.removed_keys.len() + self.forgotten.len() >= MAX_REMOVED_KEYS {
                        return Err(CodecError::TooLarge);
                    }
                    self.removed_keys.insert(at, label);
                }
            }
            Change::History(record) => {
                self.history
                    .apply(record)
                    .map_err(|_| CodecError::Refused)?;
            }
        }
        Ok(())
    }

    /// What the `end` of a snapshot of `parts` parts must say.
    pub(super) fn counts(&self, parts: usize) -> Counts {
        let model = self.model.as_ref();
        Counts {
            parts,
            model: model.is_some(),
            addresses: model.map_or(0, |m| m.addresses.len()),
            contacts: model.map_or(0, |m| m.contacts.len()),
            cuts: model.map_or(0, |m| m.cuts.len()),
            rotations_expected: model.is_some_and(|m| m.rotations_expected),
            removed_keys: self.removed_keys.len(),
            messages: self
                .history
                .conversations()
                .map(|conversation| self.history.entries(conversation).count())
                .sum(),
        }
    }

    /// Hands `sink` the plaintexts of a snapshot, one at a time: the parts, then the end.
    /// Once all are taken, later texts belong after this snapshot.
    pub fn snapshot<E: From<CodecError>>(
        &mut self,
        sink: impl FnMut(Zeroizing<Vec<u8>>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut cutter = Cutter {
            sink,
            part: Block::part(0),
            parts: 0,
            one: Wiped::default(),
        };
        if let Some(model) = &self.model {
            cutter.push(&Op::key_limit(model.version, model.key_limit))?;
            for address in model.addresses.values() {
                cutter.push(&Op::address(address))?;
            }
            for contact in model.contacts.values() {
                cutter.push(&Op::contact(contact))?;
            }
            for &mark in model.cuts.values() {
                cutter.push(&Op::cut(mark))?;
            }
            if model.rotations_expected {
                cutter.push(&Op::RotationsExpected(true))?;
            }
            if model.router_mapping {
                cutter.push(&Op::RouterMapping(true))?;
            }
            if model.language.is_some() {
                cutter.push(&Op::Language(model.language))?;
            }
        }
        for label in &self.removed_keys {
            cutter.push(&Op::removed_key(label))?;
        }
        let mut conversations: Vec<ConversationId> = self.history.conversations().collect();
        conversations.sort_unstable();
        for conversation in conversations {
            for entry in self.history.entries(conversation) {
                cutter.push(&Op::appended(conversation, entry))?;
            }
        }
        cutter.flush()?;
        let end = codec::encode_end(self.counts(cutter.parts))?;
        (cutter.sink)(end)?;
        self.forgotten.clear();
        Ok(())
    }
}

/// A mark's id, in the order of a snapshot.
fn cut_place(mark: &CutMark) -> (PeerKey, AddressId) {
    (mark.key, mark.address)
}

fn find(labels: &[KeyLabel], label: &KeyLabel) -> Result<usize, usize> {
    labels.binary_search_by(|held| held.as_str().cmp(label.as_str()))
}

fn take_out(labels: &mut Vec<KeyLabel>, label: &KeyLabel) {
    if let Ok(at) = find(labels, label) {
        labels.remove(at);
    }
}

/// Walks the saved values and the new ones, both ascending by id: returns the ids that are
/// gone and the values that are new or changed.
fn merge<K: Ord + Copy, V: Eq>(
    old: Option<&BTreeMap<K, V>>,
    new: Vec<V>,
    id: impl Fn(&V) -> K,
) -> (Vec<K>, Vec<V>) {
    let mut old = old.into_iter().flatten().peekable();
    let (mut gone, mut puts) = (Vec::new(), Vec::new());
    for value in new {
        let key = id(&value);
        while let Some((&before, _)) = old.next_if(|(held, _)| **held < key) {
            gone.push(before);
        }
        match old.next_if(|(held, _)| **held == key) {
            Some((_, held)) if *held == value => {}
            _ => puts.push(value),
        }
    }
    gone.extend(old.map(|(&key, _)| key));
    (gone, puts)
}

/// Fills parts and hands each full one on.
struct Cutter<F> {
    sink: F,
    part: Block,
    /// Parts handed on.
    parts: usize,
    /// The buffer of one change, reused.
    one: Wiped,
}

impl<E: From<CodecError>, F: FnMut(Zeroizing<Vec<u8>>) -> Result<(), E>> Cutter<F> {
    fn push(&mut self, op: &Op<'_>) -> Result<(), E> {
        self.one.clear();
        codec::encode(op, &mut self.one)?;
        if self.part.push(self.one.bytes(), 1) {
            return Ok(());
        }
        self.flush()?;
        if self.part.push(self.one.bytes(), 1) {
            Ok(())
        } else {
            Err(CodecError::TooLarge.into())
        }
    }

    fn flush(&mut self) -> Result<(), E> {
        if self.part.is_empty() {
            return Ok(());
        }
        if self.parts >= MAX_PARTS {
            return Err(CodecError::TooLarge.into());
        }
        self.parts += 1;
        let full = mem::replace(&mut self.part, Block::part(self.parts));
        (self.sink)(full.finish())
    }
}
