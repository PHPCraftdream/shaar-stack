//! What the owner keeps and where it is stored: the message history and the storage seams.
//!
//! [`History`] is the authority for the texts still to be delivered. The seams [`KeyStore`],
//! [`Journal`], [`PicturePicker`] and [`Clock`] have memory implementations here; file stores
//! come later behind the same traits.

mod history;
#[cfg(test)]
mod tests;

pub use history::{
    DeliveryState, Entry, History, HistoryError, MAX_CONVERSATION_BYTES, MAX_CONVERSATION_MESSAGES,
    MAX_HISTORY_BYTES, MAX_HISTORY_PENDING_BYTES, MAX_PENDING_BYTES, MAX_PENDING_MESSAGES,
    MESSAGE_OVERHEAD_BYTES,
};

use std::collections::HashMap;
use std::fmt;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use shaar::PeerKey;
use shaar::identity::Identity;
use tokio::sync::watch;

use crate::core::contacts::{ConversationId, KeyLabel};
use crate::core::proto::MessageId;
use crate::core::state::{AddressId, MAX_REQUESTS_PER_ADDRESS, RequestRow, Snapshot};

/// Public key characters that a key-store label repeats after `addr-`.
const LABEL_KEY_CHARS: usize = 32;

/// Number of one [`Journal::append`]; a larger one is later.
pub type Revision = u64;

/// Why a store call failed; names no key and no label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreError {
    /// No key is stored under the label.
    Missing,
    /// The store failed or its saved data cannot be read.
    Failed,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "no key is stored under this label",
            Self::Failed => "the store failed",
        })
    }
}

impl std::error::Error for StoreError {}

/// One change to persist. No variant carries a secret key.
#[derive(Clone, Eq, PartialEq)]
pub enum Record {
    /// The whole model after a change.
    Model(Snapshot),
    /// A standalone change to one address, never a model diff.
    RequestPut(RequestRow),
    RequestRemove(AddressId, PeerKey),
    RequestsSwitch(AddressId, bool),
    /// A message entered the history of a conversation.
    Appended(ConversationId, Entry),
    /// A message advanced: ours by the peer's word, an incoming one read by the user.
    State(ConversationId, MessageId, DeliveryState),
    /// The history of a conversation was removed.
    Dropped(ConversationId),
    /// The whole model after an import, which only adds. It is saved all or nothing whatever
    /// its size, and it is the only record of its append.
    Import(Snapshot),
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // A snapshot holds the user's names and notes: only its size is shown.
            Self::Model(snapshot) => f
                .debug_struct("Model")
                .field("addresses", &snapshot.addresses.len())
                .field("contacts", &snapshot.contacts.len())
                .finish(),
            Self::RequestPut(_) => f.write_str("RequestPut"),
            Self::RequestRemove(..) => f.write_str("RequestRemove"),
            Self::RequestsSwitch(..) => f.write_str("RequestsSwitch"),
            Self::Appended(conversation, entry) => f
                .debug_tuple("Appended")
                .field(conversation)
                .field(entry)
                .finish(),
            Self::State(conversation, id, state) => f
                .debug_tuple("State")
                .field(conversation)
                .field(id)
                .field(state)
                .finish(),
            Self::Dropped(conversation) => f.debug_tuple("Dropped").field(conversation).finish(),
            Self::Import(snapshot) => f
                .debug_struct("Import")
                .field("addresses", &snapshot.addresses.len())
                .field("contacts", &snapshot.contacts.len())
                .finish(),
        }
    }
}

/// Everything a journal holds: the records applied in order.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct Saved {
    /// The latest model, if one was ever saved.
    pub model: Option<Snapshot>,
    /// The message history.
    pub history: History,
}

impl Saved {
    /// Applies one record; applying it again at once changes nothing.
    pub fn apply(&mut self, record: Record) -> Result<(), HistoryError> {
        match record {
            Record::Model(snapshot) | Record::Import(snapshot) => {
                self.model = Some(snapshot);
                Ok(())
            }
            Record::RequestPut(row) => {
                let model = self.model.as_mut().ok_or(HistoryError::IdTaken)?;
                if !model.addresses.iter().any(|a| a.id == row.address) {
                    return Err(HistoryError::IdTaken);
                }
                let rows = &mut model.requests;
                let at = rows.binary_search_by_key(&(row.address, row.key), |r| (r.address, r.key));
                if let Err(index) = at {
                    let start = rows.partition_point(|r| r.address < row.address);
                    let end = rows.partition_point(|r| r.address <= row.address);
                    if end - start >= MAX_REQUESTS_PER_ADDRESS {
                        return Err(HistoryError::PendingFull);
                    }
                    rows.insert(index, row);
                }
                Ok(())
            }
            Record::RequestRemove(address, key) => {
                let rows = &mut self.model.as_mut().ok_or(HistoryError::IdTaken)?.requests;
                if let Ok(i) = rows.binary_search_by_key(&(address, key), |r| (r.address, r.key)) {
                    rows.remove(i);
                }
                Ok(())
            }
            Record::RequestsSwitch(address, on) => {
                let model = self.model.as_mut().ok_or(HistoryError::IdTaken)?;
                let held = model.addresses.iter_mut().find(|a| a.id == address);
                held.ok_or(HistoryError::IdTaken)?.requests_on = on;
                Ok(())
            }
            other => self.history.apply(other),
        }
    }
}

impl fmt::Debug for Saved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Saved")
            .field("model", &self.model.is_some())
            .field("history", &self.history)
            .finish()
    }
}

/// Where the secret keys of the addresses are kept. The store chooses the label: a name of its
/// own, unique in the store.
pub trait KeyStore: Send + Sync + 'static {
    /// Generates and stores a new key under a new label.
    fn create(&self) -> impl Future<Output = Result<(KeyLabel, Identity), StoreError>> + Send;

    /// Stores an existing key under a new label.
    fn put(&self, identity: Identity) -> impl Future<Output = Result<KeyLabel, StoreError>> + Send;

    /// The key stored under `label`.
    fn load(&self, label: &KeyLabel) -> impl Future<Output = Result<Identity, StoreError>> + Send;

    /// Removes the key; a label with no key is not an error.
    fn delete(&self, label: &KeyLabel) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Where the model and the history are persisted.
pub trait Journal: Send + Sync + 'static {
    /// Everything saved so far.
    fn load(&self) -> impl Future<Output = Result<Saved, StoreError>> + Send;

    /// Takes records, in order, and returns their revision; never blocks. An empty list
    /// takes no revision.
    fn append(&self, records: Vec<Record>) -> Revision;

    /// The newest revision that is durably stored. A closed channel means that the journal is
    /// lost: nothing more becomes durable.
    fn durable(&self) -> watch::Receiver<Revision>;

    /// Ends the journal and returns once it holds nothing any more, such as the lock of its
    /// folder. One that holds nothing is only dropped.
    fn finish(self) -> impl Future<Output = ()> + Send
    where
        Self: Sized,
    {
        drop(self);
        std::future::ready(())
    }
}

/// Why a picture was not saved; names no path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SaveError {
    /// The user closed the dialog without a choice.
    Cancelled,
    /// There is no save dialog here.
    Unavailable,
    /// The dialog or the write failed.
    Failed,
}

/// The user's choice of picture files; the core never sees a path.
pub trait PicturePicker: Send + Sync + 'static {
    /// Tests only: the next camera frame is decoded after this receiver's sender is done.
    #[cfg(test)]
    fn scan_hold(&self) -> Option<std::sync::mpsc::Receiver<()>> {
        None
    }

    /// The chosen file, or `None` when the user closes the dialog.
    fn pick(&self) -> impl Future<Output = Option<Box<dyn Read + Send>>> + Send;

    /// The chosen keys file, or `None` when the user closes the dialog. A picker without
    /// such a dialog answers as a closed one.
    fn pick_keys(&self) -> impl Future<Output = Option<Box<dyn Read + Send>>> + Send {
        std::future::ready(None)
    }

    /// Writes the sealed keys file where the user chooses; a picker without a save dialog
    /// refuses. `writing` is set after the choice and before the first change of a file: a call
    /// dropped before that changes none.
    fn save_keys(
        &self,
        file: Vec<u8>,
        writing: Arc<AtomicBool>,
    ) -> impl Future<Output = Result<(), SaveError>> + Send {
        drop((file, writing));
        std::future::ready(Err(SaveError::Unavailable))
    }

    /// Writes `picture` where the user chooses; a picker without a save dialog refuses.
    fn save(&self, picture: Vec<u8>) -> impl Future<Output = Result<(), SaveError>> + Send {
        drop(picture);
        std::future::ready(Err(SaveError::Unavailable))
    }
}

/// The wall clock that stamps messages.
pub trait Clock: Send + Sync + 'static {
    /// Seconds since the Unix epoch.
    fn unix_seconds(&self) -> u64;
}

// The memory stores are shared with spawned calls: each lock covers one in-memory operation
// and is never held across an await.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keys kept in memory; they are gone when the program ends. A label is `addr-` and 32 hex
/// digits of the public key.
#[derive(Default)]
pub struct MemoryKeys {
    keys: Mutex<HashMap<String, Identity>>,
}

impl KeyStore for MemoryKeys {
    async fn create(&self) -> Result<(KeyLabel, Identity), StoreError> {
        let identity = Identity::generate();
        let label = self.put(identity.clone()).await?;
        Ok((label, identity))
    }

    async fn put(&self, identity: Identity) -> Result<KeyLabel, StoreError> {
        let public = PeerKey::of(&identity).to_string();
        let label = KeyLabel::new(&format!("addr-{}", &public[..LABEL_KEY_CHARS]))
            .map_err(|_| StoreError::Failed)?;
        lock(&self.keys).insert(label.as_str().to_owned(), identity);
        Ok(label)
    }

    async fn load(&self, label: &KeyLabel) -> Result<Identity, StoreError> {
        lock(&self.keys)
            .get(label.as_str())
            .cloned()
            .ok_or(StoreError::Missing)
    }

    async fn delete(&self, label: &KeyLabel) -> Result<(), StoreError> {
        lock(&self.keys).remove(label.as_str());
        Ok(())
    }
}

#[derive(Default)]
struct Log {
    saved: Saved,
    appended: Revision,
    held: bool,
    refused: bool,
}

/// A journal in memory: durable at once, unless [`MemoryJournal::hold`] was called. It keeps
/// the applied records, not their log, so the history bounds hold here too.
pub struct MemoryJournal {
    log: Mutex<Log>,
    durable: watch::Sender<Revision>,
}

impl Default for MemoryJournal {
    fn default() -> Self {
        Self {
            log: Mutex::default(),
            durable: watch::Sender::new(0),
        }
    }
}

impl MemoryJournal {
    /// Holds durability back until [`MemoryJournal::release`].
    pub fn hold(&self) {
        lock(&self.log).held = true;
    }

    /// Makes every appended revision durable and stops holding.
    pub fn release(&self) {
        let mut log = lock(&self.log);
        log.held = false;
        self.durable.send_replace(log.appended);
    }
}

impl Journal for MemoryJournal {
    async fn load(&self) -> Result<Saved, StoreError> {
        let log = lock(&self.log);
        if log.refused {
            return Err(StoreError::Failed);
        }
        Ok(log.saved.clone())
    }

    fn append(&self, records: Vec<Record>) -> Revision {
        let mut log = lock(&self.log);
        if records.is_empty() {
            return log.appended;
        }
        for record in records {
            // A record that does not fit what is saved makes the journal unreadable.
            if log.saved.apply(record).is_err() {
                log.refused = true;
            }
        }
        log.appended += 1;
        if !log.held {
            self.durable.send_replace(log.appended);
        }
        log.appended
    }

    fn durable(&self) -> watch::Receiver<Revision> {
        self.durable.subscribe()
    }
}

/// A picker that answers with the bytes a test chose.
#[derive(Default)]
pub struct MemoryPicker {
    next: Mutex<Option<Vec<u8>>>,
}

impl MemoryPicker {
    /// Sets the file the next pick returns; without one the pick is a closed dialog.
    pub fn choose(&self, file: Vec<u8>) {
        *lock(&self.next) = Some(file);
    }
}

impl PicturePicker for MemoryPicker {
    async fn pick(&self) -> Option<Box<dyn Read + Send>> {
        let file = lock(&self.next).take()?;
        Some(Box::new(Cursor::new(file)))
    }

    async fn pick_keys(&self) -> Option<Box<dyn Read + Send>> {
        self.pick().await
    }
}

/// A clock that moves only when it is set.
#[derive(Debug, Default)]
pub struct MemoryClock(AtomicU64);

impl MemoryClock {
    /// Sets the time.
    pub fn set(&self, unix_seconds: u64) {
        self.0.store(unix_seconds, Ordering::Relaxed);
    }
}

impl Clock for MemoryClock {
    fn unix_seconds(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
