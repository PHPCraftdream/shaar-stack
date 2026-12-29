//! The task of one live session: it drives the conversation of a contact over one stream and
//! reports to the owner on a bounded channel, where it may await the send, since the owner
//! never awaits one. Its last note carries the conversation back, so every event of a
//! session precedes its end.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use super::net::Wire;
use crate::core::contacts::ContactId;
use crate::core::proto::{
    Conversation, ConversationEvent, ConversationState, DriverCommand, DriverError, TextMessage,
    drive,
};

/// Events of one stream that wait to be passed on.
const EVENTS_QUEUE: usize = 16;

/// Which session a note is about.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SessionId {
    pub(super) contact: ContactId,
    /// Which session of the run this is.
    pub(super) epoch: u64,
}

/// What a session tells the owner.
pub(super) enum Note {
    Event(SessionId, ConversationEvent),
    /// A text, with the places it holds until its record is durable.
    Text(SessionId, TextMessage, Place),
    /// The stream is gone; the conversation is offline and ready for the next one. `true`
    /// when the peer broke the protocol.
    Ended(SessionId, Box<Conversation>, bool),
}

/// The places for texts that are passed on and not yet durable.
pub(super) struct Places {
    /// Of one contact, through all its sessions.
    pub(super) contact: Arc<Semaphore>,
    /// Of all contacts together.
    pub(super) all: Arc<Semaphore>,
}

/// The place of one text; dropping it frees it.
pub(super) struct Place {
    _contact: OwnedSemaphorePermit,
    _all: OwnedSemaphorePermit,
}

impl Places {
    /// cancel-safe: YES: a dropped call holds no place.
    async fn take(&self) -> Option<Place> {
        let contact = Arc::clone(&self.contact).acquire_owned().await.ok()?;
        let all = Arc::clone(&self.all).acquire_owned().await.ok()?;
        Some(Place {
            _contact: contact,
            _all: all,
        })
    }

    pub(super) fn try_take(&self) -> Option<Place> {
        let contact = Arc::clone(&self.contact).try_acquire_owned().ok()?;
        let all = Arc::clone(&self.all).try_acquire_owned().ok()?;
        Some(Place {
            _contact: contact,
            _all: all,
        })
    }
}

/// What makes a session wait before it passes something on.
pub(super) struct Gate {
    /// True while no session is to pass anything on.
    pub(super) hold: watch::Receiver<bool>,
    pub(super) places: Places,
}

/// Runs one session until the stream ends, or until `cut` is sent or dropped.
///
/// While the gate's `hold` is true no event is passed on, and a text also waits for a place,
/// so the driver soon stops reading the peer. A text left without a place, or held, when the
/// session ends is not taken over: it was not acknowledged, and its sender sends it again.
pub(super) async fn run<S: Wire>(
    id: SessionId,
    mut conversation: Box<Conversation>,
    stream: S,
    mut commands: mpsc::Receiver<DriverCommand>,
    mut cut: oneshot::Receiver<()>,
    gate: Gate,
    notes: mpsc::Sender<Note>,
) {
    let (events, mut reported) = mpsc::channel(EVENTS_QUEUE);
    let mut end = None;
    let Gate { mut hold, places } = gate;
    // The text that waits for a place; what follows it waits in the queue.
    let mut parked = None;
    {
        let mut driver = std::pin::pin!(drive(&mut conversation, stream, &mut commands, &events));
        let mut watched = true;
        loop {
            let held = *hold.borrow_and_update();
            tokio::select! {
                biased;
                // Dropping the driver drops the stream with whatever it was writing.
                _ = &mut cut => break,
                changed = hold.changed(), if watched => watched = changed.is_ok(),
                Some(place) = places.take(), if !held && parked.is_some() => {
                    if let Some(text) = parked.take() {
                        tell(&notes, Note::Text(id, text, place)).await;
                    }
                }
                Some(event) = reported.recv(), if !held && parked.is_none() => match event {
                    ConversationEvent::Text(text) => parked = Some(text),
                    event => tell(&notes, Note::Event(id, event)).await,
                },
                done = &mut driver => {
                    end = Some(done);
                    break;
                }
            }
        }
    }
    // Why it ended matters only when the peer broke the protocol.
    let broke = conversation.state() == ConversationState::Closed
        || matches!(end, Some(Err(DriverError::Conversation(_))));
    // A dropped driver has not detached, and a violation leaves the conversation closed.
    conversation.disconnect();
    conversation.reopen();
    // Read marks and confirmations the driver never took go to the conversation, for the
    // next stream. Texts stay pending in the history.
    commands.close();
    // Until it ends: a place the owner reserved before the close is still filled.
    while let Some(command) = commands.recv().await {
        // Refused only for a message this conversation never received.
        match command {
            DriverCommand::MarkRead(message) => {
                let _ = conversation.mark_read(message);
            }
            DriverCommand::HistoryRead(message) => {
                let _ = conversation.mark_history_read(message);
            }
            DriverCommand::Stored(message) => {
                let _ = conversation.confirm_stored(message);
            }
            _ => {}
        }
    }
    // Once one text is left, every later one is too, which keeps their order.
    let mut left = *hold.borrow();
    let parked = parked.map(ConversationEvent::Text).into_iter();
    for event in parked.chain(std::iter::from_fn(|| reported.try_recv().ok())) {
        match event {
            ConversationEvent::Text(text) => match places.try_take().filter(|_| !left) {
                Some(place) => tell(&notes, Note::Text(id, text, place)).await,
                None => left = true,
            },
            event => tell(&notes, Note::Event(id, event)).await,
        }
    }
    tell(&notes, Note::Ended(id, conversation, broke)).await;
}

async fn tell(notes: &mpsc::Sender<Note>, note: Note) {
    // It fails only when the owner is gone, and then nobody is left to tell.
    let _ = notes.send(note).await;
}
