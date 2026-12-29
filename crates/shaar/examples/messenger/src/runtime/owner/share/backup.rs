//! The keys file: exporting every own key with its contacts, and importing such a file.
//! Both hold the one dialog place until they are done. An import stores the new secret keys
//! first and then saves the model in one record, so it is taken whole or not at all.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use shaar::PeerKey;
use shaar::identity::{Identity, KeyCost};
use tokio::sync::oneshot;
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use super::super::{Env, Owner};
use super::unpanicked;
use crate::core::contacts::{KeyLabel, TrustState};
use crate::core::rotation::Admission;
use crate::core::state::{Bundle, ImportError, Merged, NextIds, Snapshot, bundle_of, merge};
use crate::runtime::data::{KeyStore, PicturePicker, Record, SaveError};
use crate::runtime::{ImportReport, KeysError, KeysReply, KeysRequest};
use crate::store::keys::bundle::{BundleError, MAX_FILE_BYTES, open_bundle, seal_bundle};

/// The password cost of an exported file.
#[cfg(not(test))]
const COST: KeyCost = shaar::identity::DEFAULT_KEY_COST;
/// Cheap, for the many derivations of the tests.
#[cfg(test)]
const COST: KeyCost = KeyCost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};

impl From<BundleError> for KeysError {
    fn from(error: BundleError) -> Self {
        match error {
            BundleError::WrongOrDamaged => Self::WrongOrDamaged,
            BundleError::Newer => Self::Newer,
            BundleError::TooLarge => Self::TooLarge,
            BundleError::Failed => Self::Failed,
        }
    }
}

impl From<ImportError> for KeysError {
    fn from(error: ImportError) -> Self {
        match error {
            ImportError::Limit => Self::Limit,
            ImportError::Invalid => Self::WrongOrDamaged,
            ImportError::NoLabel => Self::Failed,
        }
    }
}

impl<E: Env> Owner<E> {
    pub(in crate::runtime::owner) fn on_keys(&mut self, request: KeysRequest) {
        match request {
            KeysRequest::Export(password, reply) => self.export_keys(password, reply),
            KeysRequest::Import(password, reply) => self.import_keys(password, reply),
        }
    }

    /// Why no export or import may begin now.
    fn keys_refusal(&self, password: &str) -> Option<KeysError> {
        if password.is_empty() {
            Some(KeysError::EmptyPassword)
        } else if !self.loaded {
            Some(KeysError::Failed)
        } else if self.share.dialog.is_some() {
            Some(KeysError::Busy)
        } else {
            None
        }
    }

    /// Takes the dialog place; the receiver ends the wait at shutdown.
    fn hold_dialog(&mut self) -> oneshot::Receiver<()> {
        let (stop, stopped) = oneshot::channel();
        self.share.dialog = Some(stop);
        stopped
    }

    fn export_keys(&mut self, password: Zeroizing<String>, reply: KeysReply<()>) {
        // An acceptance whose save is not confirmed yet, or was never
        // confirmed: the keys file could name a contact the saved state does
        // not. The user may retry the export once it is settled.
        // Asked first: whatever else is busy, the person has to know about the acceptance.
        // An accept made by hand waits for its save in `contacts.unsaved`, one made from a
        // request is also counted by the inbox: the file must name neither before it.
        let refusal = if self.requests.acceptance_pending() || !self.contacts.unsaved.is_empty() {
            Some(KeysError::AcceptancePending)
        } else {
            self.keys_refusal(&password)
        };
        if let Some(error) = refusal {
            // Refused only when nobody waits any more.
            let _ = reply.send(Err(error));
            return;
        }
        let stopped = self.hold_dialog();
        let mut published = self.model.snapshot();
        published.requests.clear();
        for address in &mut published.addresses {
            address.requests_on = true;
        }
        let writing = Arc::new(AtomicBool::new(false));
        let call = export(
            Arc::clone(&self.keys),
            Arc::clone(&self.share.picker),
            published,
            password,
            Arc::clone(&writing),
        );
        // Export is read-only. Finish it even when model-writing callbacks are fenced.
        self.exports.spawn(async move {
            let done = tokio::select! {
                biased;
                _ = stopped => Err(match writing.load(Ordering::Acquire) {
                    // The write goes on without us.
                    true => KeysError::SaveUnknown,
                    false => KeysError::Cancelled,
                }),
                done = unpanicked(call) => done.unwrap_or(Err(KeysError::Failed)),
            };
            let apply: super::super::Apply<E> = Box::new(move |owner| {
                owner.share.dialog = None;
                let _ = reply.send(done);
            });
            apply
        });
    }

    fn import_keys(&mut self, password: Zeroizing<String>, reply: KeysReply<ImportReport>) {
        let refusal = self.keys_refusal(&password).or_else(|| {
            // Nothing new is taken on that could not be saved.
            (!self.can_save() || self.behind()).then_some(KeysError::Failed)
        });
        if let Some(error) = refusal {
            let _ = reply.send(Err(error));
            return;
        }
        let stopped = self.hold_dialog();
        let call = read(Arc::clone(&self.share.picker), password);
        self.spawn(
            async move {
                tokio::select! {
                    biased;
                    _ = stopped => Err(KeysError::Cancelled),
                    done = unpanicked(call) => done.unwrap_or(Err(KeysError::Failed)),
                }
            },
            move |owner: &mut Self, read| match read {
                Ok(bundle) => owner.store_keys(bundle, reply),
                Err(error) => owner.end_import(reply, Err(error)),
            },
        );
    }

    fn end_import(
        &mut self,
        reply: KeysReply<ImportReport>,
        done: Result<ImportReport, KeysError>,
    ) {
        self.share.dialog = None;
        let _ = reply.send(done);
    }

    /// Stores the keys of the addresses that are not there yet.
    fn store_keys(&mut self, bundle: Bundle, reply: KeysReply<ImportReport>) {
        let new: Vec<Option<Identity>> = bundle
            .addresses
            .iter()
            .map(|address| {
                let key = PeerKey::of(&address.identity);
                let held = self.model.addresses().any(|own| own.key() == key);
                (!held).then(|| address.identity.clone())
            })
            .collect();
        let keys = Arc::clone(&self.keys);
        self.spawn_or(
            async move { put_all(keys.as_ref(), new).await },
            || None,
            move |owner: &mut Self, labels| match labels {
                Some(labels) => owner.take_import(&bundle, &labels, reply),
                None => owner.end_import(reply, Err(KeysError::Failed)),
            },
        );
    }

    /// Joins the bundle to the model as it is now, in one step, and saves it.
    fn take_import(
        &mut self,
        bundle: &Bundle,
        labels: &[Option<KeyLabel>],
        reply: KeysReply<ImportReport>,
    ) {
        let next = NextIds {
            address: self.lifecycle.next_id,
            contact: self.contacts.next_contact,
            conversation: self.contacts.next_conversation,
        };
        let merged = if !self.can_save() || self.behind() {
            Err(KeysError::Failed)
        } else {
            let changes = &self.changes;
            merge(&self.model, bundle, labels, next, |own, key| {
                changes.moved_from(own, key)
            })
            .map_err(KeysError::from)
            .and_then(|merged| {
                // A host admits a bounded number of keys.
                if over_capacity(
                    &changes.admission(&merged.model),
                    &merged,
                    self.contacts.key_capacity,
                ) {
                    Err(KeysError::Limit)
                } else {
                    Ok(merged)
                }
            })
        };
        let merged = match merged {
            Ok(merged) => merged,
            Err(error) => {
                for label in labels.iter().flatten() {
                    self.delete_key(label.clone());
                }
                return self.end_import(reply, Err(error));
            }
        };
        // Cut marks alone change the model too, and must be saved.
        let changed = self.model != merged.model;
        // A new cut mark changes how the contacts of its address are shown.
        let marked = merged.model.cuts().map(|mark| mark.address);
        self.output.contacts.extend(marked.filter(|&address| {
            let mut contacts = merged.model.contacts_of(address);
            contacts.any(|contact| {
                let mut keys = contact.keys().keys().iter();
                keys.any(|&key| {
                    merged.model.is_cut(address, key) && !self.model.is_cut(address, key)
                })
            })
        }));
        self.model = merged.model;
        // A key that no address took, such as one of a skipped address.
        for label in labels.iter().flatten() {
            if !self.model.addresses().any(|own| own.key_label() == label) {
                self.delete_key(label.clone());
            }
        }
        let report = ImportReport {
            addresses: merged.addresses.len(),
            contacts: merged.contacts.len(),
            skipped: merged.skipped,
        };
        if !changed {
            return self.end_import(reply, Ok(report));
        }
        self.lifecycle.next_id = merged.next.address;
        self.contacts.next_contact = merged.next.contact;
        self.contacts.next_conversation = merged.next.conversation;
        let snapshot = self.model.snapshot();
        let revision = self.append(vec![Record::Import(snapshot)]);
        for &address in &merged.addresses {
            let Some(key) = self.model.address(address).map(|found| found.key()) else {
                continue;
            };
            self.qr.send_modify(|keys| {
                keys.insert(address, key);
            });
            self.output.contacts.insert(address);
        }
        let mut accepted = Vec::new();
        for &id in &merged.contacts {
            let Some(contact) = self.model.contact(id) else {
                continue;
            };
            self.output.contacts.insert(contact.address());
            if contact.trust() == TrustState::Accepted {
                accepted.push(id);
                // Admitted only once it is saved, as an accept is.
                self.contacts.unsaved.insert(id, revision);
            }
        }
        self.output.addresses = true;
        // The model was already changed in memory. A failed durable acknowledgement can mean
        // either that the append was not written or that it was written and the reply was lost.
        // Do not delete the keys: either outcome may need them on reopen.
        self.after_durable(revision, move |owner: &mut Self, saved| {
            for id in accepted {
                if saved && owner.contacts.unsaved.get(&id) == Some(&revision) {
                    owner.contacts.unsaved.remove(&id);
                    owner.admit_contact(id);
                }
            }
            let done = if saved {
                Ok(report)
            } else {
                Err(KeysError::SaveUnconfirmed)
            };
            owner.end_import(reply, done);
        });
        self.rotations_changed();
    }
}

/// Whether an address that gained a contact would have to admit more than `capacity` keys.
fn over_capacity(admission: &Admission<'_>, merged: &Merged, capacity: usize) -> bool {
    merged.contacts.iter().any(|&id| {
        let contact = merged.model.contact(id);
        contact.is_some_and(|contact| {
            let admitted = admission.admitted(contact.address(), |_| true);
            admitted.len() > capacity
        })
    })
}

/// Stores the keys that are given; `None`, with nothing left behind, when one fails.
async fn put_all<K: KeyStore>(
    keys: &K,
    new: Vec<Option<Identity>>,
) -> Option<Vec<Option<KeyLabel>>> {
    let mut labels: Vec<Option<KeyLabel>> = Vec::with_capacity(new.len());
    for identity in new {
        let label = match identity {
            Some(identity) => match keys.put(identity).await {
                Ok(label) => Some(label),
                Err(_) => {
                    for made in labels.iter().flatten() {
                        // The failure of the storing is the one reported.
                        let _ = keys.delete(made).await;
                    }
                    return None;
                }
            },
            None => None,
        };
        labels.push(label);
    }
    Some(labels)
}

async fn export<K: KeyStore, P: PicturePicker>(
    keys: Arc<K>,
    picker: Arc<P>,
    snapshot: Snapshot,
    password: Zeroizing<String>,
    writing: Arc<AtomicBool>,
) -> Result<(), KeysError> {
    let mut identities = Vec::with_capacity(snapshot.addresses.len());
    for address in &snapshot.addresses {
        let loaded = keys.load(&address.key_label).await;
        identities.push(loaded.map_err(|_| KeysError::Failed)?);
    }
    let bundle = bundle_of(&snapshot, identities).ok_or(KeysError::Failed)?;
    let sealed = spawn_blocking(move || seal_bundle(&bundle, &password, COST))
        .await
        .map_err(|_| KeysError::Failed)??;
    let saved = picker.save_keys(sealed, writing).await;
    saved.map_err(|error| match error {
        SaveError::Cancelled => KeysError::Cancelled,
        SaveError::Unavailable => KeysError::Unavailable,
        SaveError::Failed => KeysError::Failed,
    })
}

/// The bundle of the file the user picks.
async fn read<P: PicturePicker>(
    picker: Arc<P>,
    password: Zeroizing<String>,
) -> Result<Bundle, KeysError> {
    let file = picker.pick_keys().await.ok_or(KeysError::Cancelled)?;
    spawn_blocking(move || opened(file, &password))
        .await
        .map_err(|_| KeysError::Failed)?
}

fn opened(file: Box<dyn Read + Send>, password: &str) -> Result<Bundle, KeysError> {
    let mut bytes = Vec::new();
    // One byte over the bound, so a longer file is refused and not cut short.
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| KeysError::Failed)?;
    Ok(open_bundle(&bytes, password)?)
}
