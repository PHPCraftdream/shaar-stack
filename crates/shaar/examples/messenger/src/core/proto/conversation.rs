//! The pure conversation state machine: no I/O and no clock.

use std::collections::VecDeque;
use std::fmt;

use shaar::PeerKey;
use shaar::identity::Identity;

use crate::core::DisplayName;

use super::wire::{Frame, Hello, IdentityCard, MessageId, MessageText, TextMessage, TimestampHint};

/// Most unacknowledged messages held in the outbox.
pub const MAX_OUTBOX_MESSAGES: usize = 256;
/// Most unacknowledged text bytes held in the outbox (1 MiB).
pub const MAX_OUTBOX_BYTES: usize = 1024 * 1024;
/// Bounded window of message ids remembered for duplicate suppression.
pub const DEDUP_WINDOW: usize = 512;
/// Control frames that one peer outbox can cause: Received and Read for each text it sends,
/// whether it is new and then confirmed, or sent again.
const PEER_CONTROL_RESERVE: usize = 2 * MAX_OUTBOX_MESSAGES;
/// Queued control frames up to which the application's own Read marks are taken: Hello,
/// the Read replay of a reconnect and 256 new marks.
const MARK_READ_LIMIT: usize = 1 + DEDUP_WINDOW + 256;
/// Bound on queued control frames (Hello, acks and Bye) awaiting the driver. A peer that
/// keeps its own outbox bound can never reach it, however slowly this side writes.
pub const MAX_PENDING_CONTROL: usize = MARK_READ_LIMIT + PEER_CONTROL_RESERVE;
/// Most KeyChange frames of one stream that are reported; each makes the owner ask.
const MAX_KEY_CHANGES: u8 = 8;

/// The conversation lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversationState {
    /// No stream is attached; queued texts remain in the outbox.
    Offline,
    /// A stream is attached and the peer's Hello has not arrived yet.
    AwaitingHello,
    /// Both sides have sent Hello on the current stream.
    Active,
    /// Our Bye is queued; the session ends once it is written.
    Leaving,
    /// The peer violated the protocol; [`Conversation::reopen`] allows another session.
    Closed,
}

/// One observable outcome of receiving a frame.
///
/// A message state never moves backwards. After a reconnect the replayed `Read` can arrive
/// before the `Received` of the re-sent text, so whoever keeps a history keeps the later
/// state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConversationEvent {
    /// The peer's Hello claim; display it, never trust it implicitly.
    PeerHello(Hello),
    /// A new incoming text, already de-duplicated. It is acknowledged only after
    /// [`Conversation::confirm_stored`]; until then a later stream delivers it again.
    Text(TextMessage),
    /// The peer acknowledged delivery of one of our texts.
    Received(MessageId),
    /// The peer says it has read this text. The id may be unknown: match it with the
    /// stored history.
    Read(MessageId),
    /// The peer ended the session; unacknowledged texts stay in the outbox.
    PeerBye,
    /// The peer says it offers us a move to another key.
    KeyChange,
    /// A driver command was refused; the connection and conversation continue.
    NotQueued {
        /// The message id the refused command named.
        id: MessageId,
        /// Why the state machine refused the command.
        error: ConversationError,
    },
}

/// Why the state machine refused an operation. Messages echo no input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversationError {
    /// A protocol violation closed the conversation.
    Closed,
    /// The operation needs an attached stream.
    NotConnected,
    /// A stream is already attached.
    AlreadyConnected,
    /// The Hello card is not one that the peer of this connection signed for us.
    CardNotForUs,
    /// The outbox or the pending control queue reached its bound.
    Backpressure,
    /// The sender-chosen message id is already pending in the outbox.
    DuplicateMessageId,
    /// The message id is not in the received-message window.
    UnknownMessage,
    /// A frame arrived outside its allowed conversation state.
    UnexpectedFrame,
}

impl fmt::Display for ConversationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("the conversation is closed"),
            Self::NotConnected => formatter.write_str("no stream is attached to the conversation"),
            Self::AlreadyConnected => formatter.write_str("a stream is already attached"),
            Self::CardNotForUs => {
                formatter.write_str("the identity card is not the peer's card for us")
            }
            Self::Backpressure => formatter.write_str("the conversation bound is full"),
            Self::DuplicateMessageId => {
                formatter.write_str("the message id is already in the outbox")
            }
            Self::UnknownMessage => {
                formatter.write_str("the message id is not in the receive window")
            }
            Self::UnexpectedFrame => formatter.write_str("the frame is not allowed in this state"),
        }
    }
}

impl std::error::Error for ConversationError {}

struct OutboxEntry {
    id: MessageId,
    time: TimestampHint,
    text: MessageText,
    sent: bool,
}

struct SeenEntry {
    id: MessageId,
    read: bool,
    /// The application keeps the text, so the peer may be told.
    stored: bool,
    /// A read mark refused for room, which the next connect sends.
    owed: bool,
    /// Delivered on the current stream.
    reported: bool,
}

/// Pure conversation state: bounded outbox, resend flags, duplicate window and control queue.
pub struct Conversation {
    local_key: PeerKey,
    peer: PeerKey,
    local_hello: Hello,
    peer_hello: Option<Hello>,
    state: ConversationState,
    outbox: VecDeque<OutboxEntry>,
    outbox_bytes: usize,
    control: VecDeque<Frame>,
    seen: VecDeque<SeenEntry>,
    read_events: VecDeque<MessageId>,
    /// KeyChange frames reported on the current stream.
    key_changes: u8,
}

impl Conversation {
    /// Creates a conversation with `peer`: the key the transport has authenticated, never
    /// one that a message names.
    pub fn new(identity: &Identity, display_name: DisplayName, peer: PeerKey) -> Self {
        let local_key = PeerKey::of(identity);
        Self {
            local_key,
            peer,
            local_hello: Hello::new(display_name, IdentityCard::new(identity, peer)),
            peer_hello: None,
            state: ConversationState::Offline,
            outbox: VecDeque::new(),
            outbox_bytes: 0,
            control: VecDeque::new(),
            seen: VecDeque::new(),
            read_events: VecDeque::new(),
            key_changes: 0,
        }
    }

    /// Points the conversation at another key of the same contact, while offline: signs the
    /// card for the new receiver and forgets the peer's Hello. The outbox and the window of
    /// seen ids stay.
    pub fn retarget(
        &mut self,
        identity: &Identity,
        peer: PeerKey,
    ) -> Result<(), ConversationError> {
        match self.state {
            ConversationState::Offline => {}
            ConversationState::Closed => return Err(ConversationError::Closed),
            ConversationState::AwaitingHello
            | ConversationState::Active
            | ConversationState::Leaving => {
                return Err(ConversationError::AlreadyConnected);
            }
        }
        let name = self.local_hello.display_name().clone();
        self.local_key = PeerKey::of(identity);
        self.local_hello = Hello::new(name, IdentityCard::new(identity, peer));
        self.peer = peer;
        self.peer_hello = None;
        Ok(())
    }

    /// The local Hello sent on every attached stream.
    pub fn local_hello(&self) -> &Hello {
        &self.local_hello
    }

    /// The latest peer Hello claim, when one arrived.
    pub fn peer_hello(&self) -> Option<&Hello> {
        self.peer_hello.as_ref()
    }

    /// The current lifecycle state.
    pub fn state(&self) -> ConversationState {
        self.state
    }

    /// Number of unacknowledged messages in the outbox.
    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    /// Unacknowledged text bytes in the outbox.
    pub fn outbox_bytes(&self) -> usize {
        self.outbox_bytes
    }

    /// Whether the driver has a frame to send now.
    pub fn has_outbound(&self) -> bool {
        if !self.control.is_empty() {
            return true;
        }
        if !self.attached() {
            return false;
        }
        self.outbox.iter().any(|entry| !entry.sent)
    }

    /// Attaches a stream: queues Hello, re-sends the read receipts of stored texts and marks
    /// every outbox text for resend.
    pub fn connect(&mut self) -> Result<(), ConversationError> {
        match self.state {
            ConversationState::Offline => {}
            ConversationState::Closed => return Err(ConversationError::Closed),
            ConversationState::AwaitingHello
            | ConversationState::Active
            | ConversationState::Leaving => {
                return Err(ConversationError::AlreadyConnected);
            }
        }
        self.state = ConversationState::AwaitingHello;
        self.key_changes = 0;
        self.control.clear();
        self.control
            .push_back(Frame::Hello(self.local_hello.clone()));
        for entry in &mut self.seen {
            entry.reported = false;
            entry.read |= std::mem::take(&mut entry.owed);
            if entry.stored && entry.read {
                self.control.push_back(Frame::Read(entry.id));
            }
        }
        for entry in &mut self.outbox {
            entry.sent = false;
        }
        Ok(())
    }

    /// Detaches the stream while keeping the outbox and the duplicate window.
    pub fn disconnect(&mut self) {
        self.control.clear();
        if self.state != ConversationState::Closed {
            self.state = ConversationState::Offline;
        }
    }

    /// Queues one text while offline or active; enforces the message, byte and id bounds.
    pub fn enqueue_text(
        &mut self,
        id: MessageId,
        time: TimestampHint,
        text: MessageText,
    ) -> Result<(), ConversationError> {
        if self.state == ConversationState::Closed {
            return Err(ConversationError::Closed);
        }
        if self.outbox.iter().any(|entry| entry.id == id) {
            return Err(ConversationError::DuplicateMessageId);
        }
        if self.outbox.len() >= MAX_OUTBOX_MESSAGES {
            return Err(ConversationError::Backpressure);
        }
        let Some(total_bytes) = self.outbox_bytes.checked_add(text.len()) else {
            return Err(ConversationError::Backpressure);
        };
        if total_bytes > MAX_OUTBOX_BYTES {
            return Err(ConversationError::Backpressure);
        }
        self.outbox.push_back(OutboxEntry {
            id,
            time,
            text,
            sent: false,
        });
        self.outbox_bytes = total_bytes;
        Ok(())
    }

    /// [`Self::mark_read`] for a text that the caller holds as stored and received in this
    /// conversation, also when an earlier run received it and this one never saw its id.
    pub fn mark_history_read(&mut self, id: MessageId) -> Result<(), ConversationError> {
        if self.state == ConversationState::Closed {
            return Err(ConversationError::Closed);
        }
        if !self.seen.iter().any(|entry| entry.id == id) {
            if self.seen.len() >= DEDUP_WINDOW {
                // One that still waits for its confirmation is not forgotten for this.
                let Some(oldest) = self.seen.iter().position(|entry| entry.stored) else {
                    return Err(ConversationError::Backpressure);
                };
                let _ = self.seen.remove(oldest);
            }
            self.seen.push_back(SeenEntry {
                id,
                read: false,
                stored: true,
                owed: false,
                reported: false,
            });
        }
        self.mark_read(id)
    }

    /// Marks a received text as read and queues one Read acknowledgement, for a text not
    /// yet stored with its confirmation; repeat calls are no-ops. `Backpressure` is
    /// temporary: send it again later, or the next connect sends it.
    pub fn mark_read(&mut self, id: MessageId) -> Result<(), ConversationError> {
        if self.state == ConversationState::Closed {
            return Err(ConversationError::Closed);
        }
        let Some(index) = self.seen.iter().position(|entry| entry.id == id) else {
            return Err(ConversationError::UnknownMessage);
        };
        if self.seen[index].read {
            return Ok(());
        }
        if !self.attached() || !self.seen[index].stored {
            // The next connect or the confirmation sends it.
            self.seen[index].read = true;
            return Ok(());
        }
        if self.control.len() >= MARK_READ_LIMIT {
            self.seen[index].owed = true;
            return Err(ConversationError::Backpressure);
        }
        self.seen[index].read = true;
        self.control.push_back(Frame::Read(id));
        Ok(())
    }

    /// The application has stored the received text `id`: queues its Received
    /// acknowledgement, and Read when it was read. Without a stream the peer is told when it
    /// sends the text again. A repeated call does nothing.
    pub fn confirm_stored(&mut self, id: MessageId) -> Result<(), ConversationError> {
        if self.state == ConversationState::Closed {
            return Err(ConversationError::Closed);
        }
        let attached = self.attached();
        let Some(entry) = self.seen.iter_mut().find(|entry| entry.id == id) else {
            return Err(ConversationError::UnknownMessage);
        };
        if std::mem::replace(&mut entry.stored, true) || !attached {
            return Ok(());
        }
        let read = entry.read;
        let needed = if read { 2 } else { 1 };
        // A full queue drops the acknowledgement: the text sent again is answered.
        if self.control.len().saturating_add(needed) <= MAX_PENDING_CONTROL {
            self.control.push_back(Frame::Received(id));
            if read {
                self.control.push_back(Frame::Read(id));
            }
        }
        Ok(())
    }

    /// Queues the note that this side offers the peer a move to another key. A repeat while
    /// one waits, and a call without a stream, does nothing.
    pub fn key_change(&mut self) {
        if self.attached()
            && self.control.len() < MARK_READ_LIMIT
            && !self.control.contains(&Frame::KeyChange)
        {
            self.control.push_back(Frame::KeyChange);
        }
    }

    /// Applies one received frame and returns its observable event, if any.
    pub fn receive(
        &mut self,
        frame: Frame,
    ) -> Result<Option<ConversationEvent>, ConversationError> {
        match self.state {
            ConversationState::Closed => return Err(ConversationError::Closed),
            ConversationState::Offline | ConversationState::Leaving => {
                return Err(ConversationError::NotConnected);
            }
            ConversationState::AwaitingHello | ConversationState::Active => {}
        }
        match frame {
            Frame::Hello(hello) => {
                if self.state != ConversationState::AwaitingHello {
                    return Err(self.unexpected());
                }
                if hello.card().key() != self.peer || !hello.card().verify(self.local_key) {
                    self.state = ConversationState::Closed;
                    self.control.clear();
                    return Err(ConversationError::CardNotForUs);
                }
                self.peer_hello = Some(hello.clone());
                self.state = ConversationState::Active;
                Ok(Some(ConversationEvent::PeerHello(hello)))
            }
            Frame::Bye => {
                self.state = ConversationState::Offline;
                self.control.clear();
                Ok(Some(ConversationEvent::PeerBye))
            }
            Frame::Text(message) => {
                if self.state != ConversationState::Active {
                    return Err(self.unexpected());
                }
                let id = message.id();
                if let Some(index) = self.seen.iter().position(|entry| entry.id == id) {
                    // One not yet stored is not acknowledged, and whoever got it may have
                    // dropped it: it is delivered again, once a stream.
                    if !self.seen[index].stored {
                        let told = std::mem::replace(&mut self.seen[index].reported, true);
                        return Ok((!told).then_some(ConversationEvent::Text(message)));
                    }
                    let already_read = self.seen[index].read;
                    let needed = if already_read { 2 } else { 1 };
                    if self.control.len().saturating_add(needed) > MAX_PENDING_CONTROL {
                        return Err(ConversationError::Backpressure);
                    }
                    self.control.push_back(Frame::Received(id));
                    if already_read {
                        self.control.push_back(Frame::Read(id));
                    }
                    return Ok(None);
                }
                if self.control.len() >= MAX_PENDING_CONTROL {
                    return Err(ConversationError::Backpressure);
                }
                if self.seen.len() >= DEDUP_WINDOW {
                    let _ = self.seen.pop_front();
                }
                self.seen.push_back(SeenEntry {
                    id,
                    read: false,
                    stored: false,
                    owed: false,
                    reported: true,
                });
                Ok(Some(ConversationEvent::Text(message)))
            }
            Frame::Received(id) => {
                if self.state != ConversationState::Active {
                    return Err(self.unexpected());
                }
                let Some(index) = self.outbox.iter().position(|entry| entry.id == id) else {
                    return Ok(None);
                };
                let Some(entry) = self.outbox.remove(index) else {
                    return Ok(None);
                };
                self.outbox_bytes = self.outbox_bytes.saturating_sub(entry.text.len());
                Ok(Some(ConversationEvent::Received(id)))
            }
            Frame::Read(id) => {
                if self.state != ConversationState::Active {
                    return Err(self.unexpected());
                }
                if self.read_events.contains(&id) {
                    return Ok(None);
                }
                if self.read_events.len() >= DEDUP_WINDOW {
                    let _ = self.read_events.pop_front();
                }
                self.read_events.push_back(id);
                Ok(Some(ConversationEvent::Read(id)))
            }
            Frame::KeyChange => {
                if self.state != ConversationState::Active {
                    return Err(self.unexpected());
                }
                if self.key_changes >= MAX_KEY_CHANGES {
                    return Ok(None);
                }
                self.key_changes += 1;
                Ok(Some(ConversationEvent::KeyChange))
            }
        }
    }

    /// Takes the next frame to send (control frames first, then unacked texts in order).
    pub fn next_outbound(&mut self) -> Option<Frame> {
        if let Some(frame) = self.control.pop_front() {
            return Some(frame);
        }
        if !self.attached() {
            return None;
        }
        for entry in &mut self.outbox {
            if !entry.sent {
                entry.sent = true;
                return Some(Frame::Text(TextMessage::new(
                    entry.id,
                    entry.time,
                    entry.text.clone(),
                )));
            }
        }
        None
    }

    /// Ends the session: queues Bye as the last frame. The outbox and the duplicate window
    /// stay for the next [`Conversation::connect`].
    pub fn say_bye(&mut self) -> Result<(), ConversationError> {
        match self.state {
            ConversationState::Closed => return Err(ConversationError::Closed),
            ConversationState::Offline | ConversationState::Leaving => {
                return Err(ConversationError::NotConnected);
            }
            ConversationState::AwaitingHello | ConversationState::Active => {}
        }
        self.control.clear();
        self.control.push_back(Frame::Bye);
        self.state = ConversationState::Leaving;
        Ok(())
    }

    /// Allows another session after a protocol violation; the outbox and the duplicate
    /// window are kept. No effect in any other state.
    pub fn reopen(&mut self) {
        if self.state == ConversationState::Closed {
            self.state = ConversationState::Offline;
        }
    }

    /// Whether a stream is attached and texts may flow.
    fn attached(&self) -> bool {
        matches!(
            self.state,
            ConversationState::AwaitingHello | ConversationState::Active
        )
    }

    pub(crate) fn abort(&mut self) {
        self.state = ConversationState::Closed;
        self.control.clear();
    }

    fn unexpected(&mut self) -> ConversationError {
        self.state = ConversationState::Closed;
        self.control.clear();
        ConversationError::UnexpectedFrame
    }
}
