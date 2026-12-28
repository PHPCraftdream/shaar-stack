//! The message history of every conversation, bounded in memory.
//!
//! An outgoing text is pending while it is queued: it is never evicted, and a new one is
//! refused at the pending bounds. Every change returns the [`Record`] that replays it, and
//! eviction follows from the records alone.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;

use super::Record;
use crate::bridge::{
    self, ConversationPage, ErrorCode, MessageDirection, MessageState, MessageView,
    conversation_page,
};
use crate::core::contacts::ConversationId;
use crate::core::proto::{MAX_OUTBOX_BYTES, MAX_OUTBOX_MESSAGES, MessageId, MessageText};

/// Most messages kept for one conversation.
pub const MAX_CONVERSATION_MESSAGES: usize = 1000;
/// Most text bytes kept for one conversation (2 MiB).
pub const MAX_CONVERSATION_BYTES: usize = 2 * 1024 * 1024;
/// What each message is charged beyond its text against the bounds of all conversations,
/// for its entry, its index slots and its allocation.
pub const MESSAGE_OVERHEAD_BYTES: usize = 256;
/// Most bytes kept for all conversations (16 MiB): the texts and the charge of each message.
pub const MAX_HISTORY_BYTES: usize = 16 * 1024 * 1024;
/// Most pending messages of one conversation: what its outbox takes.
pub const MAX_PENDING_MESSAGES: usize = MAX_OUTBOX_MESSAGES;
/// Most pending text bytes of one conversation: what its outbox takes.
pub const MAX_PENDING_BYTES: usize = MAX_OUTBOX_BYTES;
/// Most pending bytes of all conversations (4 MiB), charged likewise.
pub const MAX_HISTORY_PENDING_BYTES: usize = 4 * 1024 * 1024;

/// How far a message got. It only moves up this order, so `Failed` follows `Queued` alone
/// and a later proof of arrival replaces it. A written but unacknowledged text stays queued.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DeliveryState {
    /// Not yet acknowledged by the peer: pending.
    Queued,
    /// Given up.
    Failed,
    /// Acknowledged by the peer; also the state of a new incoming message.
    Delivered,
    /// Read: ours by the peer, an incoming one by the user.
    Read,
}

impl From<DeliveryState> for MessageState {
    fn from(state: DeliveryState) -> Self {
        match state {
            DeliveryState::Queued => Self::Queued,
            DeliveryState::Failed => Self::Failed,
            DeliveryState::Delivered => Self::Delivered,
            DeliveryState::Read => Self::Read,
        }
    }
}

/// One message of a conversation.
#[derive(Clone, Eq, PartialEq)]
pub struct Entry {
    /// The id the sender chose.
    pub id: MessageId,
    /// Who sent it.
    pub direction: MessageDirection,
    /// The text.
    pub text: MessageText,
    /// Unix seconds of the local clock when the message entered the history.
    pub time: u64,
    /// How far it got.
    pub state: DeliveryState,
}

impl Entry {
    fn view(&self) -> MessageView {
        MessageView {
            id: self.id.into(),
            direction: self.direction,
            text: (&self.text).into(),
            state: self.state.into(),
        }
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("direction", &self.direction)
            .field("time", &self.time)
            .field("state", &self.state)
            .field("bytes", &self.text.len())
            .finish()
    }
}

/// Why a message was refused; carries no text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryError {
    /// The conversation already holds another message under the id.
    IdTaken,
    /// A bound of the pending texts is full.
    PendingFull,
}

impl fmt::Display for HistoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::IdTaken => "the message id is taken",
            Self::PendingFull => "the pending messages are at their bound",
        })
    }
}

impl std::error::Error for HistoryError {}

/// One conversation: entries by ascending sequence number, found by message id.
#[derive(Clone, Default)]
struct Thread {
    entries: VecDeque<(u64, Entry)>,
    index: HashMap<MessageId, u64>,
    pending: BTreeSet<u64>,
    /// Incoming entries the user has not read.
    unread: usize,
    bytes: usize,
    pending_bytes: usize,
    next: u64,
}

// The sequence numbers are left out: a replayed thread is numbered anew.
impl PartialEq for Thread {
    fn eq(&self, other: &Self) -> bool {
        let entries = self.entries.iter().map(|slot| &slot.1);
        let pending = self.pending.iter().map(|&sequence| self.at(sequence));
        entries.eq(other.entries.iter().map(|slot| &slot.1))
            && pending.eq(other.pending.iter().map(|&sequence| other.at(sequence)))
    }
}

impl Eq for Thread {}

impl Thread {
    fn position(&self, sequence: u64) -> Option<usize> {
        self.entries
            .binary_search_by_key(&sequence, |slot| slot.0)
            .ok()
    }

    fn find(&self, id: MessageId) -> Option<usize> {
        self.position(*self.index.get(&id)?)
    }

    fn at(&self, sequence: u64) -> Option<&Entry> {
        self.position(sequence).map(|at| &self.entries[at].1)
    }

    fn push(&mut self, entry: Entry) {
        let sequence = self.next;
        self.next += 1;
        let size = entry.text.len();
        self.bytes += size;
        if entry.state == DeliveryState::Queued {
            self.pending.insert(sequence);
            self.pending_bytes += size;
        }
        self.unread += usize::from(is_unread(&entry));
        self.index.insert(entry.id, sequence);
        self.entries.push_back((sequence, entry));
    }

    /// Drops the oldest entry that is not pending. The scan passes pending entries only,
    /// which are bounded.
    fn evict_oldest(&mut self) -> bool {
        let Some(at) = self
            .entries
            .iter()
            .position(|slot| slot.1.state != DeliveryState::Queued)
        else {
            return false;
        };
        let Some((_, entry)) = self.entries.remove(at) else {
            return false;
        };
        self.index.remove(&entry.id);
        self.unread -= usize::from(is_unread(&entry));
        self.bytes -= entry.text.len();
        self.shrink();
        true
    }

    /// Gives back room once a container is under a quarter full, so that an evicted
    /// conversation does not keep what it once held. Half stays free: amortized constant.
    fn shrink(&mut self) {
        let length = self.entries.len();
        if length < self.entries.capacity() / 4 {
            self.entries.shrink_to(2 * length);
        }
        if length < self.index.capacity() / 4 {
            self.index.shrink_to(2 * length);
        }
    }

    /// Moves a message to a state above `Queued`.
    fn raise(&mut self, id: MessageId, state: DeliveryState) {
        let Some(&sequence) = self.index.get(&id) else {
            return;
        };
        let Some(at) = self.position(sequence) else {
            return;
        };
        let entry = &mut self.entries[at].1;
        let was_unread = is_unread(entry);
        entry.state = state;
        self.unread -= usize::from(was_unread && !is_unread(entry));
        if self.pending.remove(&sequence) {
            self.pending_bytes -= entry.text.len();
        }
    }

    /// The size under which the conversation competes for eviction.
    fn evictable_size(&self) -> Option<usize> {
        let size = charged(self.bytes, self.entries.len());
        (self.entries.len() > self.pending.len()).then_some(size)
    }
}

fn is_unread(entry: &Entry) -> bool {
    entry.direction == MessageDirection::Incoming && entry.state < DeliveryState::Read
}

/// What `messages` with `bytes` of text count against the bounds of all conversations.
fn charged(bytes: usize, messages: usize) -> usize {
    bytes + messages * MESSAGE_OVERHEAD_BYTES
}

/// The histories of all conversations.
#[derive(Clone, Default)]
pub struct History {
    threads: HashMap<ConversationId, Thread>,
    /// Conversations with something to evict, the largest last; of equals the lowest id.
    evictable: BTreeSet<(usize, Reverse<ConversationId>)>,
    bytes: usize,
    pending_bytes: usize,
    messages: usize,
    pending_messages: usize,
    /// Conversations where eviction lowered the unread count, until the owner takes them.
    uncounted: BTreeSet<ConversationId>,
}

// `uncounted` is news for the owner, not part of the history.
impl PartialEq for History {
    fn eq(&self, other: &Self) -> bool {
        self.threads == other.threads
            && self.evictable == other.evictable
            && self.bytes == other.bytes
            && self.pending_bytes == other.pending_bytes
            && self.messages == other.messages
            && self.pending_messages == other.pending_messages
    }
}

impl Eq for History {}

impl History {
    /// The conversations that hold a message, in no particular order.
    pub fn conversations(&self) -> impl Iterator<Item = ConversationId> {
        self.threads.keys().copied()
    }

    /// Text bytes held for all conversations.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Pending text bytes of all conversations.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// What counts against [`MAX_HISTORY_BYTES`].
    pub fn charged_bytes(&self) -> usize {
        charged(self.bytes, self.messages)
    }

    /// What counts against [`MAX_HISTORY_PENDING_BYTES`].
    pub fn pending_charged_bytes(&self) -> usize {
        charged(self.pending_bytes, self.pending_messages)
    }

    /// The room held for the entries and for the ids of one conversation.
    #[cfg(test)]
    pub(super) fn room(&self, conversation: ConversationId) -> (usize, usize) {
        self.threads.get(&conversation).map_or((0, 0), |thread| {
            (thread.entries.capacity(), thread.index.capacity())
        })
    }

    /// The message with `id` in `conversation`.
    pub fn entry(&self, conversation: ConversationId, id: MessageId) -> Option<&Entry> {
        let thread = self.threads.get(&conversation)?;
        thread.find(id).map(|at| &thread.entries[at].1)
    }

    /// The messages of `conversation`, oldest first.
    pub fn entries(&self, conversation: ConversationId) -> impl DoubleEndedIterator<Item = &Entry> {
        self.threads
            .get(&conversation)
            .into_iter()
            .flat_map(|thread| thread.entries.iter().map(|slot| &slot.1))
    }

    /// The pending texts of `conversation`, oldest first: the top-up of a new session.
    pub fn pending(&self, conversation: ConversationId) -> impl Iterator<Item = &Entry> {
        self.threads
            .get(&conversation)
            .into_iter()
            .flat_map(|thread| {
                thread
                    .pending
                    .iter()
                    .filter_map(move |&sequence| thread.at(sequence))
            })
    }

    /// The messages of the peer in `conversation` that the user has not read.
    pub fn unread(&self, conversation: ConversationId) -> usize {
        self.threads
            .get(&conversation)
            .map_or(0, |thread| thread.unread)
    }

    /// The conversations whose unread count eviction lowered since the last call.
    pub fn take_uncounted(&mut self) -> BTreeSet<ConversationId> {
        std::mem::take(&mut self.uncounted)
    }

    /// Whether `conversation` has a text to deliver.
    pub fn has_pending(&self, conversation: ConversationId) -> bool {
        self.threads
            .get(&conversation)
            .is_some_and(|thread| !thread.pending.is_empty())
    }

    /// Adds a text to send, queued. `None`: the same text is already held under this id.
    pub fn insert_outgoing(
        &mut self,
        conversation: ConversationId,
        id: MessageId,
        time: u64,
        text: MessageText,
    ) -> Result<Option<Record>, HistoryError> {
        let entry = Entry {
            id,
            direction: MessageDirection::Outgoing,
            text,
            time,
            state: DeliveryState::Queued,
        };
        if !self.insert(conversation, entry)? {
            return Ok(None);
        }
        Ok(self.appended(conversation, id))
    }

    /// Adds a received text, delivered. `None`: the id is already held, by a resent text or
    /// by one of ours, and the text is dropped.
    pub fn insert_incoming(
        &mut self,
        conversation: ConversationId,
        id: MessageId,
        time: u64,
        text: MessageText,
    ) -> Option<Record> {
        let entry = Entry {
            id,
            direction: MessageDirection::Incoming,
            text,
            time,
            state: DeliveryState::Delivered,
        };
        match self.insert(conversation, entry) {
            Ok(true) => self.appended(conversation, id),
            Ok(false) | Err(_) => None,
        }
    }

    /// Takes the peer's word about one of our messages: moves it up to `state`. `None`:
    /// nothing changed, because the message is unknown, is incoming or already got that far.
    pub fn advance(
        &mut self,
        conversation: ConversationId,
        id: MessageId,
        state: DeliveryState,
    ) -> Option<Record> {
        if self.entry(conversation, id)?.direction != MessageDirection::Outgoing {
            return None;
        }
        self.raise(conversation, id, state)
    }

    /// The user saw everything up to the message `id`, of either direction: marks the
    /// incoming messages up to it as read and returns a record for each newly marked one,
    /// oldest first.
    pub fn read_up_to(&mut self, conversation: ConversationId, id: MessageId) -> Vec<Record> {
        let Some(thread) = self.threads.get(&conversation) else {
            return Vec::new();
        };
        let Some(end) = thread.find(id) else {
            return Vec::new();
        };
        // Marking always covers a prefix, so the first read one ends the walk.
        let unread: Vec<MessageId> = thread
            .entries
            .range(..=end)
            .rev()
            .map(|slot| &slot.1)
            .filter(|entry| entry.direction == MessageDirection::Incoming)
            .take_while(|entry| entry.state < DeliveryState::Read)
            .map(|entry| entry.id)
            .collect();
        unread
            .into_iter()
            .rev()
            .filter_map(|id| self.raise(conversation, id, DeliveryState::Read))
            .collect()
    }

    /// Forgets a conversation, pending texts included.
    pub fn remove(&mut self, conversation: ConversationId) -> Option<Record> {
        let thread = self.threads.remove(&conversation)?;
        self.uncounted.remove(&conversation);
        if let Some(size) = thread.evictable_size() {
            self.evictable.remove(&(size, Reverse(conversation)));
        }
        self.bytes -= thread.bytes;
        self.pending_bytes -= thread.pending_bytes;
        self.messages -= thread.entries.len();
        self.pending_messages -= thread.pending.len();
        Some(Record::Dropped(conversation))
    }

    /// Replays a record. The records of a history, applied in order to an empty one, give
    /// the same history; applying one again at once changes nothing.
    pub fn apply(&mut self, record: Record) -> Result<(), HistoryError> {
        match record {
            Record::Model(_)
            | Record::Import(_)
            | Record::RequestPut(_)
            | Record::RequestRemove(..)
            | Record::RequestsSwitch(..) => {}
            Record::Appended(conversation, entry) => {
                self.insert(conversation, entry)?;
            }
            Record::State(conversation, id, state) => {
                self.raise(conversation, id, state);
            }
            Record::Dropped(conversation) => {
                self.remove(conversation);
            }
        }
        Ok(())
    }

    /// The newest page of a conversation, or the page before the message `before`; empty when
    /// that message is unknown or evicted.
    pub fn page(
        &self,
        conversation: ConversationId,
        address_id: bridge::AddressId,
        contact_id: bridge::ContactId,
        before: Option<&bridge::MessageId>,
    ) -> Result<ConversationPage, ErrorCode> {
        let thread = self.threads.get(&conversation);
        let end = match (thread, before) {
            (Some(thread), None) => thread.entries.len(),
            (Some(thread), Some(before)) => thread.find(MessageId::try_from(before)?).unwrap_or(0),
            (None, _) => 0,
        };
        let older = thread
            .into_iter()
            .flat_map(|thread| thread.entries.range(..end).rev());
        conversation_page(address_id, contact_id, older.map(|slot| slot.1.view()))
    }

    fn appended(&self, conversation: ConversationId, id: MessageId) -> Option<Record> {
        let entry = self.entry(conversation, id)?.clone();
        Some(Record::Appended(conversation, entry))
    }

    /// Moves a message of either direction up to `state`.
    fn raise(
        &mut self,
        conversation: ConversationId,
        id: MessageId,
        state: DeliveryState,
    ) -> Option<Record> {
        if state <= self.entry(conversation, id)?.state {
            return None;
        }
        self.with_thread(conversation, |thread| thread.raise(id, state));
        Some(Record::State(conversation, id, state))
    }

    /// Adds a message, evicting what the bounds require. `false`: it is already held.
    fn insert(
        &mut self,
        conversation: ConversationId,
        mut entry: Entry,
    ) -> Result<bool, HistoryError> {
        if entry.direction == MessageDirection::Incoming {
            entry.state = entry.state.max(DeliveryState::Delivered);
        }
        if let Some(held) = self.entry(conversation, entry.id) {
            let same = held.direction == MessageDirection::Outgoing && held.text == entry.text;
            return match entry.direction {
                MessageDirection::Outgoing if !same => Err(HistoryError::IdTaken),
                MessageDirection::Outgoing | MessageDirection::Incoming => Ok(false),
            };
        }
        let size = entry.text.len();
        if entry.state == DeliveryState::Queued && !self.has_pending_room(conversation, size) {
            return Err(HistoryError::PendingFull);
        }
        // Room first, so that the new message is never the one evicted. The pending bounds
        // are far below the others, so there is always something to evict.
        self.evict(conversation, |thread| {
            while (thread.entries.len() >= MAX_CONVERSATION_MESSAGES
                || thread.bytes + size > MAX_CONVERSATION_BYTES)
                && thread.evict_oldest()
            {}
        });
        while self.charged_bytes() + charged(size, 1) > MAX_HISTORY_BYTES {
            let Some(&(_, Reverse(largest))) = self.evictable.last() else {
                break;
            };
            self.evict(largest, |thread| {
                thread.evict_oldest();
            });
        }
        self.with_thread(conversation, |thread| thread.push(entry));
        Ok(true)
    }

    /// Evicts from one conversation and notes it when an unread text went.
    fn evict(&mut self, conversation: ConversationId, change: impl FnOnce(&mut Thread)) {
        let before = self.unread(conversation);
        self.with_thread(conversation, change);
        if self.unread(conversation) < before {
            self.uncounted.insert(conversation);
        }
    }

    fn has_pending_room(&self, conversation: ConversationId, size: usize) -> bool {
        let (count, bytes) = self.threads.get(&conversation).map_or((0, 0), |thread| {
            (thread.pending.len(), thread.pending_bytes)
        });
        count < MAX_PENDING_MESSAGES
            && bytes + size <= MAX_PENDING_BYTES
            && self.pending_charged_bytes() + charged(size, 1) <= MAX_HISTORY_PENDING_BYTES
    }

    /// Changes one conversation and keeps the totals and the eviction order in step; an
    /// empty conversation is dropped.
    fn with_thread(&mut self, conversation: ConversationId, change: impl FnOnce(&mut Thread)) {
        let thread = self.threads.entry(conversation).or_default();
        if let Some(size) = thread.evictable_size() {
            self.evictable.remove(&(size, Reverse(conversation)));
        }
        self.bytes -= thread.bytes;
        self.pending_bytes -= thread.pending_bytes;
        self.messages -= thread.entries.len();
        self.pending_messages -= thread.pending.len();
        change(thread);
        self.bytes += thread.bytes;
        self.pending_bytes += thread.pending_bytes;
        self.messages += thread.entries.len();
        self.pending_messages += thread.pending.len();
        if let Some(size) = thread.evictable_size() {
            self.evictable.insert((size, Reverse(conversation)));
        }
        if thread.entries.is_empty() {
            self.threads.remove(&conversation);
        }
    }
}

impl fmt::Debug for History {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("History")
            .field("conversations", &self.threads.len())
            .field("messages", &self.messages)
            .field("bytes", &self.bytes)
            .field("pending_bytes", &self.pending_bytes)
            .finish()
    }
}
